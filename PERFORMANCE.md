# Performance findings

**What changed for a developer?** The edit loop can reuse prior script analysis. A different workflow compares exported CPU rates and checks playtest interval budgets without modifying the game. The measurements below are on a shared Linux machine. No Roblox Studio or on-device improvement has been measured.

## Editor requests

[PR #7](https://github.com/userchrispo/arbiter-cli/pull/7) measures the full stdio request and response after a save. Both versions reload the files. The candidate hashes source and metadata, retains a bounded per-script result, and recomputes date-dependent waivers, ordering and coverage. The old single-file cache could not handle a directory. The agent alternated which binary ran first within each scenario. Process and driver shared one logical CPU.

| Synthetic one-file edit | Pairs | Median wall ms before → after | Population SD ms | Median CPU ms | Peak session KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 tiny handlers | 21 | 11.369 → 7.013 | 4.408 → 13.457 | 10.162 → 5.880 | 7,076 → 7,616 |
| 1,024 mixed scripts | 21 | 34.951 → 13.086 | 8.441 → 48.957 | 34.608 → 12.689 | 6,752 → 6,800 |
| 256 mixed, 512 rows per data module | 21 | 83.174 → 8.739 | 28.898 → 3.298 | 83.056 → 8.601 | 10,224 → 10,280 |
| 128 handlers, 100 tiers each | 21 | 45.433 → 4.581 | 20.399 → 3.056 | 44.700 → 3.996 | 6,060 → 6,224 |
| 128 handlers, 400 tiers each | 15 | 176.002 → 7.405 | 27.303 → 2.698 | 175.461 → 6.728 | 7,060 → 7,188 |

The most expensive fixture forces syntax verification on unchanged flagged scripts. Its single edit preserved byte length and mtime. Eight edits instead took 180.889 → 19.664 ms. A following ledger request on **unchanged** input took 180.158 → 4.391 ms. All replies matched byte for byte. The large response still crossed the pipe.

**Costs.** Eleven fresh sessions on the default 256-script mix measured first requests at 12.047 → 14.884 ms and configuration misses at 11.344 → 13.515 ms. The 1,024-script maximum rose from 65.411 to 243.733 ms despite a lower p95. Do not assume better tails or lower memory. Set `ARBITER_MCP_NO_CACHE=1` on the server and restart to opt out. The server still reads files. The cache caps encoded findings and handlers at 256 KiB in addition to 25,000 slots and allocator overhead.

## Whole-command timings

- [Merged patch preview](https://github.com/userchrispo/arbiter-cli/pull/11). For 400 assigned imports at the end of a synthetic file the median fell from 522.114 to 10.187 ms (SD 65.662 → 4.533, 15 pairs). Complete top-level statements allow one batch with syntax checks before and after. Ambiguous edits retain per-step parsing. At 25 assigned imports the ratio was 1.87×. A continuation control took 4.387 → 4.550 ms. A single proposal showed little difference. This optimization does not accelerate separate proposals from `patch --json`.
- [Policy validation](https://github.com/userchrispo/arbiter-cli/pull/8). A tiny valid sanitizer fixture took 1.884 → 1.926 ms median (SD 1.098 → 2.527, 31 pairs). The release executable grew by 178,304 bytes. Accept that cost to report malformed policy instead of silently dropping findings.
- [Startup and imports](https://github.com/userchrispo/arbiter-cli/pull/9). In 21 A/A pairs on main, `--version` took 1.658 and 1.594 ms median. A generated binary demo took 11.865 and 12.831 ms. A different, much larger XML hierarchy took 39.197 and 39.941 ms. These workloads cannot establish format superiority. The real plugin scan showed high host variance. Startup work is small compared with the parser-heavy request on this host.

## New capabilities and their costs

| Workflow | Measured scope | Result |
| --- | --- | --- |
| [Static review](https://github.com/userchrispo/arbiter-cli/pull/6) | 31 fresh processes, 2,000 synthetic scripts, 60 candidate parses | Median 19.127 ms, SD 2.399, CPU 18.904 ms, 4,724 KiB. All 160 groups counted. Five shown and 155 explicitly omitted. |
| [CPU growth](https://github.com/userchrispo/arbiter-cli/pull/4) | 15 pairs of 10,000 synthetic functions each, one seeded increase | Median 42.726 ms, SD 19.481, CPU 24.274 ms, 8,484 KiB. Selected the one increase after duration normalization. |
| [Interval comparison](https://github.com/userchrispo/arbiter-cli/pull/5) | Earlier recorder, 21 comparisons of 1,200 samples against themselves | Median 1.784 ms, SD 1.751, CPU 1.577 ms, 2,660 KiB. Synthetic export 7,443 bytes. |
| [Mock plugin signal](https://github.com/userchrispo/arbiter-cli/pull/5) | Earlier recorder, 21 paired runs in the release Luau CLI | Idle 44.632 ns, active 126.499 ns, paired median difference 74.127 ns, SD 33.515. Excludes setup, Stats, UI and export. |

The [hierarchy experiment](https://github.com/userchrispo/arbiter-cli/pull/10) compares two ways to return a diagnostic count. With 8,192 synthetic descendants and four replacements per read, 240 reads took 104.265 → 1.977 ms (31 pairs, SD 20.481 → 2.507). Full churn took 40.821 → 87.692 ms for 24 reads. A single query took 0.510 → 1.576 ms. The retained table and event handling cost more than a fresh count in those controls. This standalone simulation cannot predict a game speedup.

[Reproduction](BENCHMARKS.md) · [Non-additive leaderboard](10WH-LEADERBOARD.md) · [Verification journal](ENGINEERING-JOURNAL.md)

## Cost of the initial Studio panel

The Studio panel records 100–1,200 intervals only on request. Its chart and comparison run after the recording listeners disconnect. The release Luau CLI took 0.129 ms median for one 1,200-interval summary and comparison after stopping (31 batches of 200, SD 0.078 ms across batch averages). The separate callback trial above measures the actual plugin attached to a simulated signal. A combined test observed a median 105.957 ns difference (SD 39.134) on another run. These results exclude native UI, Stats, export, device scheduling and rendering. Record those separately in Studio before adopting a budget.

The static checker initially rejected the expanded plugin due to cumulative delimiter counts. After charging only open matching delimiters, the real updated source took 11.269 ms median to review (SD 4.235, CPU 10.971 ms, 10,076 KiB peak, 31 runs). It produced zero performance groups. A zero count cannot certify that the plugin is cheap in Studio.

## Allocation traffic and interrupted inputs

[The loader-signature check](https://github.com/userchrispo/arbiter-cli/pull/13) used to normalize almost every indexed field or call. The new gate first checks for bytes needed by at least one existing signature, then reuses three buffers. In 31 alternating CLI pairs on generated files with 30,000 rows, indexed fields took 17.093 → 4.787 ms (SD 3.433 → 1.277). Vector3 calls took 37.268 → 13.613 ms (SD 9.863 → 3.038). Marker-rich rows took 47.398 → 35.453 ms (SD 8.536 → 11.448). The real plugin control took 2.504 → 2.602 ms (SD 0.655 → 0.315). The candidate preserved output on all seven inputs and 100 additional generated scripts.

A separate instrumented build counted 300,332 → 332 allocation requests on the Vector3 fixture. An independent Rust allocator probe also counted a reduction of 300,000, while its peak live requested bytes fell only from 2,472,064 to 2,471,823. The old temporary strings were short-lived. Median process peak RSS on the timed builds was 5,324 → 5,084 KiB. The 99.89% reduction concerns allocation calls alone.

[Interrupted binary saves](https://github.com/userchrispo/arbiter-cli/pull/12) now yield a retryable input error. Every proper prefix of a generated 1,416-byte binary demo returned an MCP tool error, then the same process read the complete demo. The valid demo took 11.186 → 11.097 ms (61 alternating pairs, SD 50.401 → 7.342) with a 256 MiB process address-space limit. No improvement in healthy-file speed established. Other corruption and decompression limits remain separate concerns.

## Measuring the changes together

This run combines the reviewed revisions in PRs #4–13 on `5b60499`, with no change to main. A fresh benchmark compared the combined release executable and the saved reference on CPU 2. The plugin in the candidate tree was the input for **both** executables. The numbers below supersede any attempt to multiply individual improvements.

| Matched workload | Pairs | Wall median ms before → after | Population SD ms | CPU median ms | Peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| One edited handler, 128 × 400 tiers | 15 | 169.981 → 7.694 | 27.556 → 8.669 | 169.132 → 7.005 | 7,024 → 7,512 |
| Eight edits, same project | 15 | 167.277 → 15.861 | 68.399 → 10.830 | 166.293 → 15.086 | Same session |
| One edit, 1,024 mixed scripts | 21 | 34.127 → 13.169 | 5.026 → 1.504 | 33.723 → 12.670 | 6,716 → 7,024 |
| Merged preview, 400 assigned imports | 11 | 471.265 → 9.800 | 45.426 → 3.164 | 469.619 → 9.624 | 7,928 → 7,912 |
| Merged preview, 25 continuations | 11 | 3.462 → 4.463 | 1.430 → 1.372 | 3.350 → 4.348 | 3,904 → 4,108 |
| Indexed fields | 15 | 11.503 → 3.256 | 2.652 → 0.304 | 11.406 → 3.177 | 3,932 → 4,380 |
| Vector3 calls | 15 | 26.658 → 10.998 | 10.102 → 2.556 | 26.466 → 10.779 | 5,272 → 5,480 |
| Plugin via relative path | 15 | 2.213 → 2.221 | 1.236 → 0.353 | 2.084 → 2.096 | 3,048 → 3,376 |

The combined binary can have **higher** peak RSS despite fewer allocations. The first two rows share a single session per binary. For the mixed project, one-edit p95 was 45.014 → 15.441 ms and p99 was 51.077 → 16.804 ms. The parser-heavy edit still returned a median 207,558 bytes. A separate 4,096-request depth-eight replay produced identical response digests and 2,128,813 stdout bytes. That replay checks output under backpressure. One session per binary cannot establish a throughput improvement.

## Editor status, recovery and path interpretation

- [Counts instead of a full download](https://github.com/userchrispo/arbiter-cli/pull/14). On 4,000 synthetic findings, a Python MCP client got the same severity, rule, verification, waiver and ledger counts with 2,911,587 → 443 bytes per median reply. That is 99.9848% less **stdout traffic**. The full arm aggregates the detailed reply locally. The summary arm intentionally omits individual findings. Median request-to-count time was 132.031 → 43.989 ms (SD 55.058 → 32.588, 31 pairs). Server CPU was 44.485 → 23.479 ms and Python CPU 42.245 → 0.148 ms. No network savings are inferred. On a 129-script fixture with tiny handlers and one edited file, 197,552 → 449 bytes yielded 10.770 → 4.733 ms (SD 10.314 → 7.947). A single clean file saved only 125 bytes. Check `tools/list` before requesting `summary: true`. Older servers can return full source details.
- [Bounded MCP input](https://github.com/userchrispo/arbiter-cli/pull/15). In 31 paired sessions an incomplete 16 MiB JSON line followed by a ping used 19,288 → 3,864 KiB median peak RSS. Rejecting an oversized line earlier changed the error code. The valid ping still succeeded. Normal batches of 4,096 pings took 16.912 → 18.323 ms median (SD 6.538 → 9.296). A complete message above 1 MiB is now rejected, even when valid.
- [Workspace directory hints](https://github.com/userchrispo/arbiter-cli/pull/16). A relative plugin path took 2.483 → 2.763 ms (SD 0.607 → 0.232, 31 pairs). An absolute path under the host's workspace had a different report after the fix. We exclude that result from speed rankings. Allow for changed baselines on upgrade.

A second combined run with #14–16 still returned full reports for ordinary requests. Median one-edit time was 183.671 → 7.299 ms (SD 39.093 → 3.471, 15 pairs) on the 128-handler case and 32.338 → 12.587 ms (SD 3.340 → 1.411, 21 pairs) on the mixed project. The eight-edit mixed p99 rose from 46.751 to 141.058 ms. The summary feature bypasses caching. Using the combined binary on both sides for 15 pairs on **tiny** handlers, client time was 4.885 → 2.971 ms (SD 1.199 → 0.795), but server CPU was 2.847 → 2.889 ms. Use summaries for counts and full reports for inspecting individual issues. A summary may cost more than a warm response.

## How much scene churn is too much?

We reran the [standalone hierarchy example](https://github.com/userchrispo/arbiter-cli/pull/10) with 24 reads throughout. For 8,192 mock objects and four replacements per read the 31-pair medians were 10.993 → 1.462 ms (SD 2.477 → 0.682). At 1,024 replacements the ratio was 1.37×. At 1,536 replacements it was 1.05× with high variance, and at 2,048 it was 0.85×. A prior sweep during compilation also lost at 2,048 replacements. There is no defensible universal cutoff. In a disposable copy of `examples/hierarchy`, replace the three final `compare` calls in `bench.luau` with the following and run `luau -O2 bench.luau`.

```luau
for _, count in {4, 64, 256, 512, 1024, 1536, 2048, 4096, 8192} do
    compare(24, count)
end
```

## Earlier combined release

At tree `b8ba705`, the first fourteen implementation and benchmark proposals, including the Studio panel and final diagnostic corrections, were rebuilt against the pinned main. The tree hash and exact revisions are in [the replay instructions](BENCHMARKS.md). The unchanged plugin control uses main's original source in a neutral temporary path. The expanded panel is tested separately because the two diagnostic corrections change its expected report.

| Synthetic workload | Pairs | Wall median ms before → after | Population SD ms | CPU median ms | Peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Heavy one-file edit | 15 | 176.590 → 7.612 | 20.240 → 20.528 | 175.242 → 6.767 | 7,048 → 7,488 |
| Mixed one-file edit | 21 | 31.317 → 12.417 | 9.712 → 27.360 | 30.990 → 11.732 | 6,684 → 6,972 |
| 400 assigned imports | 11 | 405.091 → 8.782 | 61.668 → 2.974 | 404.804 → 8.457 | 7,972 → 8,048 |
| 30,000 indexed fields | 15 | 11.887 → 3.466 | 1.238 → 1.802 | 11.739 → 3.355 | 4,008 → 4,428 |

On the mixed case p95 improved from 46.285 to 28.182 ms, but p99 rose from 71.459 to 140.806 ms. With 21 observations, this is the slowest sample. Neither a tail-latency gain nor lower overall RSS is established. The 4,000-finding summary still returned 443 bytes in place of a 2,911,587-byte detailed report. Its session peak increased by 496 KiB. For a legitimate claim hint following 2,500 labels, [#17](https://github.com/userchrispo/arbiter-cli/pull/17) measured 17.643 → 18.111 ms (31 pairs, SD 8.042 → 19.689). Its improvement is diagnostic precision.

## Wide dashboard release

The earlier implementation tree `ccb9a1d` combines PRs #4–18 against main at `5b60499`. The 15 proposals include the new Studio dashboard with separately sampled client FPS, guarded editing in the optional bundle, and a revised parser budget for large scripts with many independent declarations. This is a separate run on the shared host. Compare only the two arms in a row.

| Synthetic workload | Pairs | Wall median ms before → after | Population SD ms | CPU median ms | Peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Heavy one-file edit | 15 | 217.815 → 8.250 | 34.026 → 2.983 | 216.359 → 7.658 | 6,920 → 7,552 |
| Mixed one-file edit | 21 | 38.502 → 16.360 | 5.734 → 3.315 | 38.055 → 15.620 | 6,616 → 7,236 |
| 400 assigned imports | 11 | 652.603 → 17.763 | 67.893 → 7.756 | 652.200 → 17.394 | 7,884 → 8,016 |
| 30,000 indexed fields | 15 | 19.711 → 7.296 | 4.753 → 3.489 | 19.479 → 6.906 | 3,980 → 4,436 |
| Original real plugin, security scan | 15 | 2.018 → 2.184 | 0.570 → 0.694 | 1.932 → 2.020 | 2,956 → 3,316 |

**Tail and resource tradeoffs.** Mixed one-edit p95 fell from 49.349 to 19.654 ms, p99 from 53.451 to 27.425 ms. The corresponding unchanged p99 rose from 63.136 to 161.101 ms. Each p99 here is one sample. The 4,096 pipelined control returned the same bytes but delivered 22,105 → 17,612 requests/s in this run. Its batch medians were 0.208 → 0.290 ms (SD 0.422 → 0.545). Configuration changes on the heavy case measured 90.396 → 92.391 ms over five pairs. Other controls include faster cases and slower cases. No universal speed, throughput or memory improvement is supported.

**Recording cost.** On 21 pairs, the release Luau mock used 51.618 ns idle (SD 13.177) and 221.594 ns recording (SD 29.963). Median paired difference was 164.063 ns (SD 27.705). This includes a mock frame property, excluding native UI and engine access. The 7,468-byte synthetic capture passed through the combined CLI in 2.010 ms (SD 1.043), CPU 1.749 ms (SD 1.033), peak 2,964 KiB (SD 77). The dashboard and the optional edit review have no measured native overhead here.

**Actual source coverage.** The previous script-wide syntax charge rejected the expanded plugin. The updated static preflight retains a global operator budget, peak depth, per-span guard and byte/token caps. It parsed the 48,363-byte recorder and 65,746-byte bundle in 22.740 ms (SD 11.437) and 27.639 ms (SD 2.889) over 31 launches on the static-review branch. This is a coverage improvement. Conservative rejection of some valid scripts remains possible.

**An eligible game edit.** For 10,000 child-membership checks over 256 mock children, the snapshot-and-search batch took 8.780 ms (sample SD 1.216) versus 0.584 ms (0.237) for direct checks. A 4,096-descendant control gave the snapshot path free traversal and charged it only for cloning and searching the array. For 3,000 checks, 62.202 ms (21.270) fell to 0.331 ms (0.086). Each comparison used 31 alternating pairs and matched checksums. The [benchmark and limitations](https://github.com/userchrispo/arbiter-cli/blob/9838e0d4f498a72d9db2767f0f51e283ac0fae02/docs/hierarchy-membership.md) explain why Lua tables cannot establish native query cost. These results cannot predict the FPS change in any game.

## Five optional Studio edits

The timings below cover specific algorithms in a standalone Luau process. All five are synthetic. We matched the inputs, outputs and work in each pair. The first columns report the separate PR trials and the last column reports a second run from the combined checkout. Each uses 31 alternating pairs after warmup, release Luau `658989e` at `-O2`, Linux x86-64, one logical CPU. Batch medians and standard deviations are in milliseconds. SD is sample SD for the first two rows and population SD for the rest.

| Repeated work per batch | Original median (SD) | Proposed median (SD) | Independent repeat, original → proposed (SD) |
| --- | ---: | ---: | ---: |
| Look up one of 256 children 10,000 times | 8.780 (1.216) | 0.584 (0.237) | 10.529 (4.473) → 0.561 (0.104) |
| Rebuild 4 newest-first lists of 4,096 cards | 13.188 (2.424) | 0.433 (0.211) | 15.298 (19.950) → 0.608 (0.821) |
| Join 512 text rows 8 times | 11.596 (5.638) | 0.442 (0.247) | 13.510 (3.785) → 0.469 (0.464) |
| Check emptiness 4,000 times, 1,024 children, 25% empty | 5.563 (8.029) | 0.433 (0.350) | 6.627 (1.383) → 0.387 (0.542) |
| Build 4 lists of 4,096 names with 1,024 distinct | 8.470 (1.806) | 0.699 (0.216) | 8.983 (1.279) → 0.755 (0.199) |

The repeat had shared-host noise. The card batches ranged from 11.836 to 120.067 ms before and 0.440 to 5.007 after. Label batches ranged from 9.013 to 26.113 and 0.358 to 2.329. Name batches ranged from 7.429 to 13.680 and 0.550 to 1.513. Results track the extra copies, shifts or searches eliminated in each loop. A stress case joining a single 128 KiB label reduced 126.319 ms to 0.863 on repeat. This does not measure a normal frame.

**Where the change loses.** Four-row text batches slowed from 0.373 to 0.613 ms on repeat. Eight-name lists slowed from 1.556 to 1.680. A one-child empty check took 2.297 versus 2.548. Temporary arrays and lookup tables cost memory. Hierarchy surrogates do not include native C++ calls, visibility rules or real scene traversal. Skip small inputs. Skip code whose behavior depends on unusual equality, weak references, introspection or custom globals. The share of a game's frame time spent in any of these loops is unknown. No ratios can be added or translated into FPS.

## Cost of the dashboard and AI connections

- Over 21 measured pairs, the final standalone recorder mock took 44.555 ns per idle signal (population SD 7.938) and 205.201 recording (17.269). Median paired addition was 150.551 ns (17.506). The release reader compared full synthetic captures in 1.416 ms wall (0.953), 1.326 ms CPU (0.875), peak RSS 2,900 KiB (53.082). Native event dispatch, Studio rendering and engine calls are excluded.
- The optional activity sampler added 0.04037 ms (0.02321) per 1,200 mock updates. Repeats added 0.04223 and 0.02791 ms. This measures 40 table-backed checks with setup and teardown. It cannot bound engine latency or establish a graphics bottleneck.
- Separate 100-request tests used real loopback and simulated clients. A synthetic provider reply took 0.4150 ms median (SD 0.5140, p95 0.7375). Sharing and reading through a stdio subprocess took 0.562 ms (1.528, p95 1.330). Repeats took 0.3568 and 0.4584 ms. No live inference, internet delay or Studio UI is included.
- The static review now charges operators on the most expensive nested group path. The previous guard rejected a 110,518-byte release candidate. It passed in 31.575 ms on the updated branch (SD 4.503 over 31 launches). The final 110,886-byte kit also passed. This extends coverage. Limits can still decline otherwise valid inputs.

## Repeated playtests and assistant reviews

The follow-up used main at `671e7d3` on the shared Linux x86-64 host. Timings below give medians with population standard deviations. The [benchmark instructions](BENCHMARKS.md#repeat-reviews-and-assistant-setup) link the individual revisions.

| Task | Before | After | Interpretation |
| --- | --- | --- | --- |
| Summarize six 1,200-update captures, final review build, 31 alternating rounds | 4.848 ms (2.451) | 2.246 ms (1.680) | One process handles all six files. Three earlier CLI pairs needed a Python aggregation step. |
| Child CPU for the same comparison | 4.228 ms (2.122) | 1.974 ms (1.553) | Excludes Python CPU. All aggregate fields matched. Output fell from 3,074 to 1,047 bytes by omitting individual records. |
| One Git edit with 65 findings, 21 rounds | 34,422 B compact JSON, 1,336 B Markdown | 442 B brief | All groups and counts kept. One representative location per group. No source lines or waiver text. |
| Full plugin build, 21 pairs | 52.063 ms (13.433) | 51.099 ms (16.858) | The same 110,886 bytes with one flag. No reliable speed difference. |
| Project skill installation, 31 fresh projects | No installer | 1.696 ms (0.599) | Matching rerun 1.547 ms (0.816). Two static files. No host startup or model time included. |

The [earlier repeat trial](https://github.com/userchrispo/arbiter-cli/blob/2076ebcf8a0f35919fdb391cba3e07c71429bcbd/docs/repeated-playtests.md) measured 4.315 → 1.793 ms before a help text correction. The host variance makes exact ratios sensitive to scheduling. Both builds compared the same inputs. A single synthetic pair suggested shorter waits, while the middle p95 across three runs increased by 0.9 ms and one delay reached 95 ms. A median can also hide a single stall. Keep the individual recordings.

The [brief format trial](https://github.com/userchrispo/arbiter-cli/blob/1bdf96b0dd1fab2a66c3db18d4cf7a5b898cb8ab/docs/brief.md) measured 8.43 (2.26), 8.63 (11.47) and 9.59 (2.11) ms for compact JSON, Markdown and brief respectively on the 65-match fixture. At 4,001 matches in just two groups the outputs were 2,095,920, 1,346 and 452 bytes. New groups and longer labels increase the summary. The complete scan still runs. These are stdout bytes. No token, billing, RAM or network saving was measured.

### Combined recheck

A separate Linux run combined the four previews before the final skill wording edit. After competing builds stopped, 31 alternating rounds gave **6.491 → 2.545 ms** wall time (SD 1.859 → 1.561) and **5.092 → 1.938 ms** child CPU (SD 1.480 → 1.124). The output sizes and aggregate fields agreed. The 4,001-match test returned the same three byte counts. Its timings were 40.083, 37.977 and 39.801 ms with SD 35.553, 108.805 and 12.960. That spread prevents a useful ranking by scan speed.

The mock recorder exported 1,200 intervals in 7,468 bytes. Across 21 samples its paired callback overhead was 211 ns (SD 97), and the CLI compared the captures in 1.952 ms (SD 0.337) with median peak RSS 3,044 KiB (SD 71). Standalone Luau cannot measure Roblox rendering, event dispatch, Studio permissions or native profiler overhead.
