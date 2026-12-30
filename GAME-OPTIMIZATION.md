# Investigate a slow playtest without changing gameplay

**Start in Studio.** [Install Arbiter locally](docs/profile.md). No Rust toolchain, pairing or HTTP permission is needed. Record the same short action twice with one edit in between. Select **Save as Before** before leaving the first playtest. A result of **Mixed results** means some indicators moved in opposite directions. Check the tallest bars and replay the action. The 95% mark can improve even if the single worst pause gets longer. Clear the saved summary before changing places.

The CLI adds three independent entry points. Choose the one that matches the evidence you have. Check `arbiter --help` before use.

| Starting point | Command | Output |
| --- | --- | --- |
| A source edit | [`arbiter optimize src --diff HEAD`](docs/optimize.md) | Ranked locations where work may run frequently |
| A reproducible hitch | [`arbiter profile after.json --baseline before.json`](docs/profile.md) | Interval distribution, budget violations and the largest hitch |
| A CPU profile | [`arbiter hotspots after-cpu.json --baseline before-cpu.json --growth`](docs/hotspots.md) | Observed increases per recorded second at matched function locations |

None of these commands apply edits. Start with a development copy. Keep the camera path, input sequence, animation speed, graphical quality, test duration, player count, hardware and warmup fixed. Change one variable at a time. Test both client and server when the symptom involves replication.

## Try the Studio optimizer

The dashboard opens as a floating window. Use **Record playtest** in Play mode, then **Stop and review**. Save a reference with **Save as Before**. In a client view, higher FPS usually means smoother motion. If Studio does not supply valid frame data for both runs, compare how quickly 95 in 100 game updates arrived. Smaller times are better. The goal switch moves the dashed line. It cannot change performance.

The full dashboard checks enabled client scripts. The [Studio setup guide](README.md#start-in-studio) explains how to get the full build. The standalone recorder leaves out the edit tools. Stop Play and keep a saved copy. Choose **Optimize** and **Check scripts**, or select one script in Explorer and choose **Selected script**. The check makes no changes. Use **Next** to review up to 20 matches.

| Where to look | Work that can be avoided | What to verify |
| --- | --- | --- |
| [Long text labels](docs/textwork.md) | Adding each line copies all earlier lines. Join the finished rows once. | Compare exact text, trailing spaces and line order. Skip short labels. |
| [Newest items first](docs/tablework.md) | Inserting at the front shifts earlier items each time. Build a private list and reverse it once. | Compare each card, item identity, order and click target. |
| [Empty groups](docs/worldwork.md) | Counting every object to learn whether any exist. Stop at the first match. | Check empty, populated, nested, restricted and streamed groups. |
| [Repeated names and IDs](docs/unique.md) | Searching a growing list for each item. Remember eligible values while building the list. | Check first appearances, duplicates, object identity and extra memory. Skip short lists. |
| [Object membership](docs/hierarchy-membership.md) | Building a list to find one object. Check its parent or ancestors directly. | Move, remove and reparent the object. |

Each link describes a specific pattern and the cases it declines. These are static opportunities. A match alone gives low confidence about the impact on a frame. Start with a cost you can see in Script Profiler. [Timed synthetic examples](PERFORMANCE.md#five-optional-studio-edits) show how list size can change the outcome. Never edit scripts that depend on special environments or source line numbers.

### Example of an object check

```luau
for _, item in ipairs(candidates) do
    if table.find(workspace:GetDescendants(), item) then
        showIndicator(item)
    end
end
```

**Why this can matter.** Each check creates a list of all descendants, then searches it. A direct ancestry check needs no temporary list. The replacement guards non-instances, excludes Workspace itself and tests `item:IsDescendantOf(workspace)`. For a direct child the corresponding check compares Parent. This is a high-confidence observation about the work in the source. The runtime benefit depends on frequency, hierarchy size and the game's actual bottleneck.

**Review the proposed condition.** Check that the script already works, uses standard globals and has normal visibility of these objects. Skip uncertain cases. Index consumers, ambiguous bindings and unsupported syntax are excluded. The recognizer cannot validate the whole game. No match means no supported edit here. [Read the recognition limits](docs/hierarchy-membership.md).

**Apply this edit** requires a fresh matching source and an available undo recording. Check Studio Script Analysis and test the same route, including objects that were removed, streamed out, nested or reparented. Compare repeated captures and Script Profiler costs. For a regression choose **Restore previous code** while the last backup is available in this plugin session, use Studio Undo or restore the saved copy. Removing the plugin does not undo an applied edit.

## A repeatable investigation

Imagine a minimap starts stuttering after importing a map. A saved script now rebuilds its marker list during rendering. For a reproducible static example save the following in a **scratch file** named `Markers.client.luau`.

```luau
local RunService = game:GetService("RunService")
RunService.PreRender:Connect(function()
    local markers = workspace:GetDescendants()
    updateMarkers(markers)
end)
```

1. Run `arbiter optimize Markers.client.luau`. PERF-004 identifies the hierarchy traversal. Inspect the receiver, filters, call sites and any early return. A match cannot establish its share of CPU time.
2. Take a local **before** capture of a real, repeatable camera path in Studio. Follow [the plugin setup](docs/profile.md). Leave the bridge unpaired. Use **Record playtest** and **Stop and review** in a running playtest. Choose **Export data** and copy the JSON before ending Play. Record several runs.
3. In a separate matched run, use Developer Console → ScriptProfiler → Client → Start, replay the path and stop. Export JSON. Run `arbiter hotspots before-cpu.json`. Inspect the high-cost functions and their callers. Confirm rendering or physics work in [MicroProfiler](https://create.roblox.com/docs/performance-optimization/microprofiler). Profilers themselves can change the workload.
4. If a full enumeration is the measured bottleneck, first investigate a narrower root. A maintained index requires correct initial population, event ordering, reparenting, streaming and cleanup. The [isolated counter experiment](https://github.com/userchrispo/arbiter-cli/pull/10) helps test the tradeoff for **diagnostic counts only**. It cannot supply an ordered list or guarantee immediate consistency.
5. Review any proposed game edit manually. Compare exact marker visibility, ordering, positions, input timing and animation during motion, teleports, streaming and respawns. Repeat the same recordings. Alternate before and after. Reject the edit if behavior, visual quality or tail latency regresses.

```sh
arbiter profile after.json --baseline before.json --max-p95-increase-ms 1 --format json
arbiter hotspots after-cpu.json --baseline before-cpu.json
arbiter hotspots after-cpu.json --baseline before-cpu.json --growth
```

The example gate exits 1 when the recorded p95 increases by more than 1 ms. Select a tolerance from repeated unchanged playtests on your devices. A single budget failure is an observation. Repeat the run before calling it a regression. New functions, ambiguous locations and moved lines may be absent from the growth view. Inspect the default list too.

## Check whether the improvement lasts

Use **Export data** for each recording. **Save as Before** keeps only one summary. Record the same action three times per version, including any slow attempts. In a build with `arbiter profile --repeat`, try the [six-file comparison](https://github.com/userchrispo/arbiter-cli/blob/2076ebcf8a0f35919fdb391cba3e07c71429bcbd/docs/repeated-playtests.md). Otherwise inspect each recording separately.

| What you see | How to follow up |
| --- | --- |
| The first run looks quicker but the middle run is slower | Repeat unchanged runs to see how much the measurements normally vary. |
| Most updates arrive sooner but the longest pause gets worse | Find the slow run and replay the action around the reported time in MicroProfiler. |
| Client FPS goes up but the shop displays different prices | Restore the previous code. An incorrect result rules out the edit. |
| Script CPU falls but FPS stays flat | Check the frame cap, drawing and physics in the same scene. Avoid further script changes until you know where the time goes. |

## What the measurements can tell you

| Symptom | Evidence to collect | Preserve during verification |
| --- | --- | --- |
| Frame spikes | Heartbeat p50/p95/p99, worst interval and timeline. Compare MicroProfiler render, simulation, physics and script tasks. | Camera, input-to-action delay, displayed animation cadence and effects |
| CPU | Script Profiler CPU rates per matched function. Inspect Callgraph for nested work. | Identical workload and recording side. Do not sum overlapping costs. |
| Rendering | On a target device compare GPU timings, draw calls, transparent layers, particle fill, shadows, texture/mesh residency and UI updates. | Same scene, effects, visibility, streaming state, LOD and quality settings |
| Physics | Count spatial queries per action and inspect the simulation timeline. Compare collision contacts, constraints and moving assemblies. | Exact hit identities, distances, movement and ownership. No automatic anchoring. |
| Replication | Count messages, recipients, payload sizes where instrumented, late joins and resyncs. Observe approximate aggregate Stats rates. | Event order, discrete inputs and state equality under latency and loss. A rate snapshot cannot identify a remote. |
| DataStore | In a sandbox record calls, request budgets, retries, errors and version outcomes. Replay shutdown, throttling and reconnect. | Transaction boundaries, final committed state, idempotence and recovery. A method name cannot prove a backend write. |
| Memory | Repeat spawn/despawn or UI cycles. Inspect settled instance counts, retained listeners and memory categories over longer sessions. | Explicit cleanup, references and streamed objects. Two endpoint samples cannot prove a leak. |

The static engine targets direct inline RunService callbacks. It can miss wrappers, named functions, cross-script dependencies or work scheduled elsewhere. Its ranking uses code context, never predicted milliseconds. Heartbeat measures simulation cadence. It cannot establish displayed FPS, script CPU, GPU load or the cause of a hitch. Use real hardware for a device budget. A desktop playtest with `--budget-ms 33.34` checks that interval threshold only.

## Rollback and privacy

Keep captures local. CPU exports can reveal script, player and instance names. The plugin's bounded interval capture is independent of the legacy bridge. Closing the widget cancels an active recording. Stop and export before leaving Play. Clear Before removes the local summary. Remove the local plugin file to uninstall. Recording needs no production scripts, HTTP permissions or place edits. Applying an optional preview explicitly edits one player script. Use a separate Git branch or saved copy for any manual experiment. Restore that copy if the checks fail.

## When no edit matches

Open **Game activity** if your player recording supplied readings. Repeat the same walk with the same camera. If drawing requests vary with the inventory, repeat the action with that menu closed, then open. If physics steps take longer, inspect moving assemblies and contacts in MicroProfiler. Sparse ranges can miss short stalls. They cannot identify GPU time or blame a script. Preserve quality settings throughout.

To ask a question, choose **Ask AI**. The dashboard sends nothing until you choose to share. An edit preview describes the proposed work without attaching timings from an unrelated run. A comparison uses the timing summary. Neither includes source or project names. [Choose where to read the answer](README.md#ask-about-a-playtest). A response is a lead to check on your own device.
