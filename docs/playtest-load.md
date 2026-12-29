# What did Roblox have to draw or simulate?

A script check can come back empty even when a playtest stutters. A few readings from Roblox can help choose the next experiment. This [optional module](../studio-plugin/PlaytestLoad.luau) measures work during an existing client recording. It cannot change a game or identify the cause of a pause.

## Read the result

- **Physics steps** show how long Roblox took to update the physics simulation. Compare the same action near moving platforms, falling objects or crowds. One millisecond (ms) is one thousandth of a second.
- **Drawing requests** count individual rendering operations. Roblox reports the world, shadows, 2D interface and 3D interface separately. One request can draw more than one object. A high count alone does not establish GPU cost. Keep the categories separate.
- **Lowest to highest** covers only the readings taken. A single number means the observed values matched at display precision. A missing row means the whole series was unavailable or at least one read failed. No zero is substituted.
- The last line suggests a test for the drawing category with the biggest change in request count. Ties favor the first row. This is a lead to check. A time-consuming effect can use very few requests, and a burst between checks may be missed entirely.

For example, if the 2D readings change the most, replay opening a shop and closing it again. Compare what happens while you scroll and while the shop is still. Inspect the same route in [MicroProfiler](https://create.roblox.com/docs/performance-optimization/microprofiler) before changing any code. Keep the same camera, animation, graphics settings and device. Compare repeated captures after one change. Reject a change if movement, timing, controls or appearance differ.

## Integrate with a Studio recorder

The module does not start itself or install a toolbar. Use it inside an existing opt-in Studio client recording only. Construct one tracker at the start. Pass the real Stats service once every 30 accepted Heartbeat intervals after discarding setup. On pause, cancellation, unload or context change, discard the tracker. At successful completion, keep the summary separate from saved settings, logs, exports and AI requests.

```luau
local tracker = PlaytestLoad.new()
-- Inside the existing accepted-update callback, with a validated Stats service
if acceptedUpdates % 30 == 0 then tracker:sample(stats) end
-- Once, after stopping
local summary = tracker:finish()
local localExplanation = PlaytestLoad.explain(summary)
```

[Stats.PhysicsStepTime](https://create.roblox.com/docs/reference/engine/classes/Stats#PhysicsStepTime) is in seconds. Convert it to milliseconds by multiplying by 1,000. [SceneDrawcallCount](https://create.roblox.com/docs/reference/engine/classes/Stats#SceneDrawcallCount), [ShadowsDrawcallCount](https://create.roblox.com/docs/reference/engine/classes/Stats#ShadowsDrawcallCount), [UI2DDrawcallCount](https://create.roblox.com/docs/reference/engine/classes/Stats#UI2DDrawcallCount) and [UI3DDrawcallCount](https://create.roblox.com/docs/reference/engine/classes/Stats#UI3DDrawcallCount) are integer counts. The [engine reference](https://github.com/Roblox/creator-docs/blob/main/content/en-us/reference/engine/classes/Stats.yaml) does not specify units for RenderCPUFrameTime or RenderGPUFrameTime. Both are excluded.

The tracker stores at most five ranges and a check count. A 100–1,200-update recording supplies 3–40 checks. Sampling stops at 40, with at most 200 protected property reads. A failed or invalid property is dropped without retry, independently of other properties. Reject negative values, non-numeric and non-finite values, times over 600 seconds and counts outside signed 32-bit integer bounds. The result is nil if no series survives. Each range has `low` and `high` values under `physicsMs`, `scene`, `shadows`, `ui2d` or `ui3d`. The summary never contains the Stats object, scripts, instance names or identifiers.

## Measure observer cost

From a checkout with the Luau CLI on PATH, run the deterministic tests. The final command adds the optional synthetic timing loop.

```sh
luau-compile -O2 --null studio-plugin/PlaytestLoad.luau tests/playtest-load.luau
luau -O0 tests/playtest-load.luau
luau -O2 tests/playtest-load.luau -a bench
```

Standalone Luau release 658989e, Linux x86-64, AMD EPYC 9V74, pinned logical CPU. The baseline mock performs frame duration reads, rounding and interval collection. The sampled path adds a tracker, 40 checks and a final summary. Both arms include the optional branch. After one warmup pair, each pair alternates order and times 150 simulated recordings per arm. Numbers are median milliseconds per 1,200 updates across 31 pairs with population standard deviation in parentheses.

| Trial | Without sampler | With sampler | Paired increase |
| --- | ---: | ---: | ---: |
| First | 0.09288 (0.01821) | 0.13471 (0.02348) | 0.04037 (0.02321) |
| Repeat | 0.08924 (0.01200) | 0.13625 (0.01931) | 0.04223 (0.02009) |

Tests include all 32 field availability combinations, missing and throwing properties, invalid metrics, zero counts, extreme ranges, exact read caps and teardown. The timing loop uses synthetic table lookups. It excludes native property access, event dispatch, elapsed gameplay, text formatting and GUI cost. No Roblox FPS benefit or native overhead has been measured. On a private test place compare otherwise identical recordings with sampling disabled and enabled, including the slowest updates around each check. Remove the optional module and host calls if it affects the measurement.
