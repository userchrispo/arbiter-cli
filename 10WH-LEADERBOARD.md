# 10WH leaderboard

PRs #4–28 were measured against [main at 5b60499](https://github.com/userchrispo/arbiter-cli/commit/5b60499eed6dbf0f4e845ab5e79dc829a9fc9ddf) using Linux release builds. GitHub and the first-parent history confirm those changes merged. The next four use [671e7d3](https://github.com/userchrispo/arbiter-cli/commit/671e7d34e367ef83d9d2381c1b7a29cd01faee08) as their starting point. Status as of 2026-12-30. Each link goes to an independent pull request targeting main. None of the ratios below measures a Roblox game. The priority order reflects how often a developer might benefit, the consequence of a failure, supporting evidence and risk.

| Rank | Improvement | Before | After | Speedup | CPU saved | RAM saved | Impact | Risk | PR | Status |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | --- |
| 1 | Recover from an interrupted binary save | Session exited | Retry succeeded | — | — | — | High | Low | [#12](https://github.com/userchrispo/arbiter-cli/pull/12) | Merged, 1,416 prefixes |
| 2 | Count 4,000 findings in an editor | 132.031 ms | 43.989 ms | 3.00× | 47.22% server | 416 KiB | High | Low | [#14](https://github.com/userchrispo/arbiter-cli/pull/14) | Merged, 31 pairs |
| 3 | Bound a malformed 16 MiB MCP line | 19,288 KiB | 3,864 KiB | — | — | 15,424 KiB | High | Low | [#15](https://github.com/userchrispo/arbiter-cli/pull/15) | Merged, input cap |
| 4 | Compare Script Profiler CPU rates | Manual comparison | 42.726 ms | — | — | — | High | Low | [#4](https://github.com/userchrispo/arbiter-cli/pull/4) | Merged, 10k functions |
| 5 | Inspect physics and drawing activity | Unavailable | +0.04037 ms per capture | — | — | — | High | Low | [#24](https://github.com/userchrispo/arbiter-cli/pull/24) | Merged, mock cost |
| 6 | Build the full dashboard | 6 module paths | 1 flag | — | — | — | High | Low | [#30](https://github.com/userchrispo/arbiter-cli/pull/30) | Open, identical plugin |
| 7 | Compare three playtests per version | 4.848 ms | 2.246 ms | 2.16× | 53.31% child | — | High | Low | [#31](https://github.com/userchrispo/arbiter-cli/pull/31) | Open, 31 rounds |
| 8 | One-file MCP edit, 128 flagged handlers × 400 tiers | 176.002 ms | 7.405 ms | 23.77× | 96.17% | −128 KiB | High | Medium | [#7](https://github.com/userchrispo/arbiter-cli/pull/7) | Merged, 15 pairs |
| 9 | Reject malformed sanitizer policies | Silent suppression | Input error | — | — | — | High | Medium | [#8](https://github.com/userchrispo/arbiter-cli/pull/8) | Merged, migration review |
| 10 | Compare client FPS and update delays in Studio, check p95 in CLI | No gate | 2.010 ms combined CLI | — | — | — | High | Medium | [#5](https://github.com/userchrispo/arbiter-cli/pull/5) | Merged, Studio UI simulated |
| 11 | Rank work in frame callbacks | No static review | 19.127 ms | — | — | — | Medium | Low | [#6](https://github.com/userchrispo/arbiter-cli/pull/6) | Merged, 160 expected groups |
| 12 | Scan 30,000 indexed fields | 17.093 ms | 4.787 ms | 3.57× | 72.41% | 188 KiB | Medium | Low | [#13](https://github.com/userchrispo/arbiter-cli/pull/13) | Merged, 31 pairs |
| 13 | Verify imports and pipelined replies | Partial coverage | 4,096 replies matched | — | — | — | Medium | Low | [#9](https://github.com/userchrispo/arbiter-cli/pull/9) | Merged, harness |
| 14 | Replay both packaged AI routes | 0 cases | 4 per run | — | — | — | Medium | Low | [#28](https://github.com/userchrispo/arbiter-cli/pull/28) | Merged, 60 handoffs |
| 15 | Install a project review skill | No skill found | 1 in Codex | — | — | — | Medium | Low | [#32](https://github.com/userchrispo/arbiter-cli/pull/32) | Open, offline discovery |
| 16 | Summarize 65 findings for a tool | 34,422 B | 442 B | — | — | — | Medium | Low | [#29](https://github.com/userchrispo/arbiter-cli/pull/29) | Open, 98.7% fewer stdout bytes |
| 17 | Distinguish host and Roblox Workspace paths | Spurious plugin finding | Removed | — | — | — | Medium | Medium | [#16](https://github.com/userchrispo/arbiter-cli/pull/16) | Merged, 122 source checks |
| 18 | Preview 400 assigned imports together | 522.114 ms | 10.187 ms | 51.25× | 98.08% | 152 KiB | Medium | Medium | [#11](https://github.com/userchrispo/arbiter-cli/pull/11) | Merged, 15 pairs |
| 19 | Preview a direct child check instead of building lists, 10,000 synthetic queries | 8.780 ms | 0.584 ms | 15.04× | — | — | Medium | Medium | [#18](https://github.com/userchrispo/arbiter-cli/pull/18) | Merged, Luau mock only |
| 20 | Build a long text label once, 512 rows × 8 | 11.596 ms | 0.442 ms | 26.25× | — | — | Medium | Medium | [#20](https://github.com/userchrispo/arbiter-cli/pull/20) | Merged, synthetic labels |
| 21 | Build 4 newest-first lists of 4,096 cards | 13.188 ms | 0.433 ms | 30.44× | — | — | Medium | Medium | [#21](https://github.com/userchrispo/arbiter-cli/pull/21) | Merged, synthetic cards |
| 22 | 4,000 empty checks on groups of up to 1,024 children | 5.563 ms | 0.433 ms | 12.84× | — | — | Medium | Medium | [#22](https://github.com/userchrispo/arbiter-cli/pull/22) | Merged, mock groups |
| 23 | Deduplicate 4 lists of 4,096 names | 8.470 ms | 0.699 ms | 12.11× | — | — | Medium | Medium | [#23](https://github.com/userchrispo/arbiter-cli/pull/23) | Merged, synthetic names |
| 24 | Answer inside Studio with a provider | Unavailable | 0.4150 ms loopback | — | — | — | Medium | Medium | [#25](https://github.com/userchrispo/arbiter-cli/pull/25) | Merged, synthetic reply |
| 25 | Share with Claude or Antigravity over MCP | Unavailable | 0.562 ms local | — | — | — | Medium | Medium | [#26](https://github.com/userchrispo/arbiter-cli/pull/26) | Merged, test client |
| 26 | Add the connector to existing settings | 1 manual JSON merge | 0 manual merges | — | — | — | Medium | Medium | [#27](https://github.com/userchrispo/arbiter-cli/pull/27) | Merged, temporary files |
| 27 | Count a sparsely changing mock hierarchy 240 times | 104.265 ms | 1.977 ms | 52.73× | — | — | Low | Low | [#10](https://github.com/userchrispo/arbiter-cli/pull/10) | Merged, example only |
| 28 | Distinguish a disclaimer label from a reward action | False critical finding | Removed | — | — | — | Low | Low | [#17](https://github.com/userchrispo/arbiter-cli/pull/17) | Merged, 144 control reports |

Times are wall medians except for standalone Luau measurements, which use `os.clock()`. Dashes mean no comparable speed or resource claim. CPU saved compares median process CPU times. RAM saved is the observed change in peak RSS, negative for an increase. The edit and summary rows use session peaks. The summary time includes a Python client computing the same counts from detailed reports on main. Small RSS differences vary with the build and host. The workloads in timed rows are synthetic. See [measurements and variance](PERFORMANCE.md) and [reproduction instructions](BENCHMARKS.md).

## Additional checks on the same changes

- **#31** compares warm local report processing with three separate CLI calls and Python aggregation. Child CPU excludes Python. The first run at the earlier revision measured 2.41×. Neither ratio describes the game.
- **#29** omits excerpts and most locations. The same 65 findings in existing Markdown took 1,336 bytes. A smaller report does not imply less scanning. Avoid adding this reduction to the MCP summary in #14.
- **#30 and #32** remove setup work. No previous skill installer existed. These two entries count usability improvements only.

- **#14** cut local response bytes by 99.9848% on a synthetic dense status check. The client receives counts only. Get the full report to see individual findings. This does not measure network bandwidth.
- **#15** reduced process memory on oversized requests. Pings had no established improvement. The new size limit rejects otherwise valid inputs over 1 MiB.
- **#7** gave 2.67× on one edit across 1,024 mixed scripts, 9.20× on eight edits to the 128-handler stress case and 41.03× on an unchanged ledger request in that session. Both fresh requests and configuration changes were slower on the default project.
- **#11** gave 32.61× for 400 direct imports and 1.87× for 25 assigned imports. The fallback path can cost more. Syntax acceptance never guarantees gameplay equivalence. Explicit application is still separate.
- **#13** gave 2.74× on 30,000 Vector3 calls with 99.89% fewer allocation requests. Peak live requested memory fell only 241 bytes in an independent probe. No established improvement on the real plugin.
- **#10** lost on both a one-shot query and full churn. Its diagnostic count can be stale with deferred events. It must never replace an ordered gameplay query.

The [earlier combined run](PERFORMANCE.md#wide-dashboard-release) tested the 15 proposals together. Heavy one-edit requests took 217.815 → 8.250 ms (26.40×) and the mixed case took 38.502 → 16.360 ms (2.35×). Session memory increased in both. The prior combined run measured 23.20× and 2.52× respectively. Mixed-project tails varied by run. Counts, sessions and workloads overlap. There is no meaningful single overall multiplier.

The [five Studio edit trials](PERFORMANCE.md#five-optional-studio-edits) isolate different repeated work. Neither a task's share of frame time nor the coverage across games is known. The [activity and connection results](PERFORMANCE.md#cost-of-the-dashboard-and-ai-connections) measure added cost. #28 checks the package and reuses both connection routes. No cumulative claim combines those numbers.

## Review and unsuccessful experiments

| Review or experiment | Decision |
| --- | --- |
| Runtime reviewer on #4 and independent integration review on #5 | Cap compact exports by row count, test cancellation and stale callbacks. Require Studio validation before recommending a game budget. |
| Static engine reviewer on #7 | Check edits against main and cache bypass. Discard the source-retaining prototype (+2,704 KiB) and the clean-only variant that missed the handler workload. |
| Patcher reviewer on #8 | Reject keyword names. Review formerly ignored configurations. Valid custom sanitizer handling still has script-wide scope. |
| Independent QA on #6 and #11 | Exclude literal dead branches and escape diagnostic paths. Restrict batching to proven suffixes and compare final files. |
| Independent review on #16 | Compared relative and absolute scans, retained real Workspace hints and documented baseline changes. Explicit mapping of a Rojo project still needs a separate resolver. |
| Studio settings and layout reviewers on #5 | The first plugin host preserved arrays. Studio does not. Named keys, readback checks, a separate empty marker and tests for an unavailable setting protect Before. Simulated clips and an overlapping control were corrected. |
| Allocation reviewer on #13 | Retain buffer reservation after a large-line control exposed repeated growth. Keep both marker gates synchronized with new signatures. |
| Harness review on #7 and #9 | Discard timings with fixed per-case order. Alternate within each scenario and check full responses under backpressure. |
| Independent review of #18 and the optional #5 editor | The mock construction initially exaggerated traversal cost. Preallocate the array and compare a clone-only control. Rehearse 6,048 branch outcomes, protect same-name ancestry changes, recover after readback failure and require native verification. |
| Runtime alternative in #10 | Keep the simulator separate. Rejected a general rewrite because churn, deferred signals and streaming alter the tradeoff. |
| Independent Luau review on #20–23 | Reject ambiguous bindings and scripts that observe source lines. Preserve order and identity. Test restricted or streamed groups in Studio. Keep small inputs out of performance claims. |
| Dashboard review on #5 and #24 | An early retry discarded the previous result and export. Keep both until a new take succeeds. Hide unavailable counters and avoid attributing GPU time to drawing requests. |
| Independent privacy review on #25–27 | Block recognizable keys for a different provider. Keep credentials out of the chat route. Test repeat setup and preserve existing configuration. Use a private backup and confirm file paths. |
| Repeat and brief cross-review on #29 and #31 | Verified scope, baselines and repeated medians. Discard a speed claim for brief and a game improvement suggested by one lucky pair. |
| Install review on #30 and #32 | Require byte identity with the old plugin. Keep custom skills untouched, including differing line endings. Verify offline discovery and removal in Codex. |
| Package review on #28 | A proposed edit originally included timings from an earlier test. Remove that association. Detect request changes with a replay of both question types and deliberate negative controls. |

[Engineering journal](ENGINEERING-JOURNAL.md) · [Next decisions](ROADMAP.md) · [Playtest procedure](GAME-OPTIMIZATION.md)
