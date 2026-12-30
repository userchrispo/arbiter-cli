# Did the game get smoother, or did one run get lucky?

A shop menu opened smoothly once. The next time it froze. Before keeping an edit, run the same short test several times and compare both the usual delay and the longest pause.

## Record the same action

1. [Install the Studio dashboard](profile.md#install-locally) on a development copy. Use the same device, camera, graphics settings, player count and Studio mode throughout. Let the scene finish loading each time.
2. Start **Play**, then **Record playtest**. Open the shop, scroll once and close it. Choose **Stop and review**. Select **Export data** and save the complete JSON as `before1.json` before the next recording or leaving Play. **Save as Before** stores just one summary.
3. Repeat from the same starting state for `before2.json` and `before3.json`. Keep the action and recording lengths similar. Include slow runs.
4. Make one change. Repeat the same three runs and export `after1.json` through `after3.json`. Check controls, animations, visuals and game state during each replay.

To see how much unchanged runs vary, start with one group. Run these commands from the folder containing the files, with the [CLI installed](../README.md).

```sh
arbiter profile before1.json --repeat before2.json --repeat before3.json
```

Compare both groups with one command.

```sh
arbiter profile after1.json --repeat after2.json --repeat after3.json --baseline before1.json --baseline-repeat before2.json --baseline-repeat before3.json
```

## Read the result

**Synthetic example** from the [benchmark](../benches/repeated_playtests.py). The first pair alone looks promising. The full set gives a reason to investigate.

| Measurement | Before | After |
| --- | ---: | ---: |
| Time within which at least 95 in 100 updates arrived (p95), first run | 18.0 ms | 12.0 ms |
| Middle p95 across the three runs | 18.0 ms | 18.9 ms |
| Range of p95 values | 17.8–18.2 ms | 12.0–19.0 ms |
| Longest wait | 23 ms | 95 ms in run 2 |
| Middle sampled frame rate | 55.56 FPS | 52.91 FPS |

The middle result got 0.9 ms slower, and the ranges overlap. Normal variation could explain the change. Check the 95 ms pause even if the middle result improves. Inspect that recording with `arbiter profile after2.json`, then replay the action in [MicroProfiler](https://create.roblox.com/docs/performance-optimization/microprofiler). An isolated stall can disappear from the p95. Even separate ranges cannot establish the cause or guarantee an improvement on another device.

Each run counts once, so a longer capture gets the same weight as a shorter one. With an even number of runs the median averages the two middle readings. A run exceeds the update budget only when its p95 is above 16.67 ms by default. Use `--budget-ms 33.34` to test a different target.

Heartbeat measures time between simulation updates. Only clients with complete [frame duration samples](profile.md#read-the-report) in every recording of a group get a sampled FPS result for that group. Studio can miss or count a rendered frame twice. Never infer FPS from Heartbeat.

## Use the report in a tool

Append `--format json` for `arbiter.repeated-profile.v1`. The report contains `context`, `budget_ms`, `current` and an optional `baseline`.

* Each group includes `runs`, `runs_over_budget` and `min`, `median`, `max` for `p95_ms`, `worst_ms` and optional `sampled_fps`. For the longest wait, `worst_run` and `worst_frame` count from 1 in input order. `worst_start_ms` measures from the start of that recording. Ties use the first occurrence.
* `p95_delta_ms` and optional `sampled_fps_delta` subtract the baseline median from the current median. FPS needs complete data on both sides. `p95_ranges_overlap` includes touching endpoints. These are descriptive comparisons, with no significance test.
* Supply 2–30 separate [Heartbeat files](profile.md#ci-and-file-format) per group. Both groups must have the same count. Mixed Studio contexts, duplicate canonical paths and invalid files fail before printing a report. Arbiter cannot verify the scenario, hardware or whether separate files are copies of the same run.
* Exit 0 means the report completed. Exit 2 means an argument, file or output error. Repeat mode rejects `--fail-on-budget` and `--max-p95-increase-ms`. Use [single-recording checks](profile.md#ci-and-file-format) for those limits. All processing is local and read-only.

## Reproduce the workflow measurement

On Linux with Python 3.9+ and Rust, start at a checkout with repeat mode. Build the previous CLI in a separate worktree.

```sh
git worktree add --detach ../arbiter-before 671e7d3
(cd ../arbiter-before && cargo build --release --locked --bin arbiter --target-dir target)
cargo build --release --locked --bin arbiter --target-dir target
taskset -c 2 python3 benches/repeated_playtests.py ../arbiter-before/target/release/arbiter target/release/arbiter
```

Choose an available CPU if CPU 2 is unavailable. The harness checks matching stdout, stderr and exits for 18 existing command cases. It then compares three pair reports combined in Python against one native repeated report and checks every resulting field.

The Linux run used one AMD EPYC 9V74 logical CPU, Rust 1.101.0 release builds, Python 3.12.14 and six synthetic files with 1,200 updates each. The previous build used the same Rust sources and lockfile as `671e7d3`. After warmup, 31 rounds alternated which workflow ran first. Times show median and population standard deviation (SD).

| Workflow | Wall ms (SD) | Child CPU ms (SD) | CLI stdout |
| --- | ---: | ---: | ---: |
| Three pairs combined in Python | 4.315 (1.029) | 3.536 (0.900) | 3,074 bytes |
| One repeat report | 1.793 (0.513) | 1.568 (0.363) | 1,047 bytes |

The 2.41× wall ratio covers process launches, warm file reads, JSON handling and the aggregation step. Child CPU excludes Python. The smaller report omits individual capture details. The measurements cover local report processing only. No Studio run, device FPS gain or gameplay change was measured.
