# Reproduce the measurements

All comparisons use the same inputs on both sides, release mode, locked dependencies and a saved reference executable. See [performance results](PERFORMANCE.md) for measurements, uncertainty and exclusions. The command list covers independent branches. Run each new harness from a checkout containing its PR. The [leaderboard](10WH-LEADERBOARD.md) links each one.

## Set up two worktrees

This Linux example requires Git, Rust with Cargo, Python 3.9+, a C compiler and readable procfs. The measured host used rustc 1.101.0. Check `rustc -Vv`, CPU quota, memory limit and filesystem before comparing machines. Run from a clean candidate checkout. Use an unused sibling directory.

```sh
git fetch origin main
git worktree add --detach ../arbiter-reference 5b60499eed6dbf0f4e845ab5e79dc829a9fc9ddf
(cd ../arbiter-reference && cargo build --release --locked --bin arbiter)
cargo test --release --workspace --locked
cargo build --release --locked --bin arbiter
before="$PWD/../arbiter-reference/target/release/arbiter"
after="$PWD/target/release/arbiter"
python3 benches/diff_io.py "$before" "$after" --runs 21
```

Use an idle host, with Python assertions enabled. For security output equivalence use the same reference plugin in both arms. The new GUI source contains the identifier `disclaimer`, which triggers the earlier reward rule. #17 corrects that warning. This is an intentional diagnostic difference. To preserve the original clean-file control, run the appropriate harness in a fresh temporary copy as shown below. Keep using the actual plugin in the candidate checkout for `benches/profile.py`. The equivalence checks in the matrix for the plugin, workflow and loader use this fixed control.

```sh
fixture=$(mktemp -d)
git archive HEAD | tar -x -C "$fixture"
git show 5b60499:studio-plugin/ArbiterPlugin.server.luau > "$fixture/studio-plugin/ArbiterPlugin.server.luau"
(cd "$fixture" && python3 benches/compare.py "$before" "$after" --runs 21 --check)
(cd "$fixture" && python3 benches/loader_scan.py "$before" "$after" --runs 15)
(cd "$fixture" && python3 benches/workflows.py "$before" "$after" --runs 11 --requests 4096)
```

The existing script uses the plugin in the **current** checkout as the same input for both binaries. If comparing branches across plugin changes, record which plugin you used. Reference and candidate binaries must stay in different target directories. For equality checks involving #16, run from a neutral checkout outside a folder named Workspace. A matching host folder can cause an intentional change to the plugin report in that PR. Test the path change separately with `cargo test --release --locked -p arbiter-cli --test workspace_paths`. Run a same-binary pair first to expose noise. Compare individual improvements directly against the reference and rerun the final combination. Never add ratios across cases.

## Workload matrix

| Command after setting the variables above | Scope and checks |
| --- | --- |
| `python3 benches/mcp_summary.py "$before" "$after" --runs 31` | Full report with client-side aggregation and the opt-in counts view. Verify equal counts and compare actual reply bytes. Use the combined binary in both positions to test against a warm directory cache. |
| `python3 benches/mcp_framing.py "$before" "$after" --runs 31` | 4,096 pings, a 1 MiB message and recovery from a 16 MiB malformed line |
| `python3 benches/workflows.py "$before" "$after" --runs 21 --requests 4096 --depth 8` | New process, real plugin, generated binary, XML with 4,002 instances under the data model, Rojo-shaped source tree, malformed line recovery, pipelined unchanged requests and byte-level equivalence |
| `python3 benches/mcp_edits.py "$before" "$after" --runs 21 --scripts 1024 --rows 32 --ledger --check` | Mixed project, same-size and same-mtime one-file saves, eight edits, ledger, schema, SARIF and configuration changes |
| `python3 benches/mcp_edits.py "$before" "$after" --runs 15 --scripts 128 --handler-stride 1 --handler-rows 400 --ledger --check` | Parser-heavy synthetic edit. Compare fresh starts separately with `--sessions 11 --runs 1` on the default mix |
| `python3 benches/mcp_edits.py "$before" "$after" --runs 251 --scripts 32 --rows 8 --ledger --check` | Long-lived serial editor session. Unset `ARBITER_MCP_NO_CACHE` before collecting cache-on numbers |
| `python3 benches/loader_scan.py "$before" "$after" --runs 31` | Generated data modules, giant lines, plugin control and 100 mixed scripts. For separate GNU allocation counts see [the probe instructions](https://github.com/userchrispo/arbiter-cli/blob/3f55d061bb656184b1242c9cb17748d331ec3280/benches/loader-scan.md) |
| `python3 benches/patch_preview.py "$before" "$after" --runs 15 --check-apply` | Synthetic merged imports and fallback cases. The apply checks write only to disposable fixtures. |
| `python3 benches/optimize.py "$after" --before "$before" --runs 31` | 2,000 scripts, eight operations, two negative control sets, security scan equality and top-five ranking |
| `python3 benches/hotspots.py "$after" --runs 15` | 100, 10,000 and 100,000 functions per synthetic export. One known increase under unequal session lengths |
| `python3 benches/profile.py "$after" --luau /path/to/luau` | Real plugin code in a mock host, paired callback timings, local JSON transfer and interval summaries |
| `luau -O2 examples/hierarchy/test.luau` and `luau -O2 examples/hierarchy/bench.luau` | Identity and cleanup assertions plus one-shot, sparse and churn-heavy simulations |

For the Luau measurements, build the [official Luau CLI](https://github.com/luau-lang/luau/tree/658989e5a686c2983fc47bbf28c20a4733aef232) with `make config=release luau luau-compile`. Check plugin syntax with `luau-compile studio-plugin/ArbiterPlugin.server.luau > /dev/null`. These tools do not provide the Roblox engine.

## Reading results

- Wall time includes process start and output unless the case explicitly uses an existing MCP process. The C launcher measures fork through child exit, child user plus system CPU time and the child's high-water RSS. Linux reports KiB. RSS includes more than heap allocations.
- An MCP edit measurement starts after the editor has saved. It includes stdio, fresh filesystem reads and returning the report. The edit harness calculates CPU time from the server thread’s Linux schedstat counter. Measure one unchanged request, a save, a configuration miss and the first request separately. Batch latency is not per-request latency.
- Unless the harness says otherwise, times are medians after warmup. SD denotes population standard deviation. Percentiles use nearest rank. With only 15 or 21 runs the p99 is the maximum. Repeat on the deployment machine before changing a budget.
- The tests never flush system caches. First-process results do not simulate a cold physical disk. Logical read and write counters include pipes. No external network service or database participates. No Roblox frame rate, physical bandwidth or mobile performance can be inferred.
- For real captures, document hardware, Studio version, client or server, graphics level, warmup, action, player count and revision. Keep captures private. See [the playtest procedure](GAME-OPTIMIZATION.md).

## Rebuild the measured #4–13 combination

A local integration checkout lets you check whether independently measured improvements still cooperate. The following Bash example uses a detached worktree and local merges only. Review the linked PRs first. Run it from a clone with a configured Git identity. It stops if a measured revision is no longer in its PR history. Use an unused destination. No branch is pushed.

```bash
set -eu
git worktree add --detach ../arbiter-review-set 5b60499eed6dbf0f4e845ab5e79dc829a9fc9ddf
cd ../arbiter-review-set
while read -r number revision
do
    git fetch origin "refs/pull/${number}/head"
    git merge-base --is-ancestor "$revision" FETCH_HEAD
    git merge --no-ff --no-edit "$revision" </dev/null
done <<'REVISIONS'
4 8027b16fdf7a8032371bb0467668ff0ce71f5a2d
5 f5121a0fa3942f4794820d4a68bc0d0e651e106d
6 08230e8376f84bebc63a137d48ebf7ba7e8af324
7 fe20df85ec910f5ac01b6faa7479ef8a8343d5a5
8 a87283de156db3b791be1007a33712632a9d7647
9 d1acd82d53d42dd379fc45500b580da187a44d3a
10 438c045f22ac2ac2338e747641a4f09b44d74949
11 c624760e76df0d181b661367b8a95dfa53fc3b07
12 e19d616ec0ec04e0486beacc7bd23e754b1e197c
13 3f55d061bb656184b1242c9cb17748d331ec3280
REVISIONS
cargo test --release --workspace --locked
cargo build --release --locked --bin arbiter
cargo clippy --workspace --release --locked --all-targets --no-deps -- -D warnings
```

For the recorded combined measurements, pin the launcher and its children to a single available logical CPU with `taskset -c 2` or the local equivalent. Run the scan comparison for 31 pairs, mixed and heavy MCP cases for 21 and 15, workflow and loader cases for 15, merged previews and static review for 11, CPU export analysis for seven and the profile harness at its default. The original integration merged a small #6 follow-up after #10. The final tree contents can be checked with `git rev-parse 'HEAD^{tree}'`.
Expected tree `e3fdcfce7b213b751ccc2a1353e7b418eba644af`.

## Rebuild the first Studio and editor revisions

Continue from the previous detached integration worktree. The rows for #5 and #6 bring in follow-up commits on the existing profiling and static review proposals.

```bash
set -eu
while read -r number revision
do
    git fetch origin "refs/pull/${number}/head"
    git merge-base --is-ancestor "$revision" FETCH_HEAD
    git merge --no-ff --no-edit "$revision" </dev/null
done <<'FOLLOWUPS'
14 85bc0b7820040cfb1e4cfbe6e1531fe44ef0adc5
15 4bf47322fd6bd81ee5cf02abd6e780a5901e5363
16 895cd2a5f0e7a6feacb673fb638fd3e70a5cbbf3
5 eedd733c9c740ad47c564dcced670deabc1768d1
6 f1dc55dda1f29e88f13937392128e9d2667052f7
17 8f5b8e78ca1e25a19be913aa1bd4c9ed6833b764
FOLLOWUPS
test "$(git rev-parse 'HEAD^{tree}')" = b8ba705f50a1ba9fa4835324844b2587c34c9ef3
cargo test --release --workspace --locked
cargo build --release --locked --bin arbiter
target/release/arbiter optimize studio-plugin/ArbiterPlugin.server.luau --format json
```

Use the [Studio guide](https://github.com/userchrispo/arbiter-cli/blob/a7439c3df23cf3fa5b500943d6a000aacd241f2a/docs/profile.md) to rehearse the two example recordings and check both goals. The compiled Luau mock tests the actual event handlers. Native installation and hardware measurements need Studio.

## Replay the wide Studio dashboard and optional optimizer

Continue in the same detached worktree. These are public heads tested together before the documentation PR. This process leaves the main branch untouched.

```bash
set -eu
while read -r number revision
do
    git fetch origin "refs/pull/${number}/head"
    git merge-base --is-ancestor "$revision" FETCH_HEAD
    git merge --no-ff --no-edit "$revision" </dev/null
done <<'WIDE'
5 a7439c3df23cf3fa5b500943d6a000aacd241f2a
18 9838e0d4f498a72d9db2767f0f51e283ac0fae02
6 e857c4a19d13b08d7fd5a3e89c92ea2cc1a7b826
WIDE
test "$(git rev-parse 'HEAD^{tree}')" = ccb9a1d0775f4fa5f889ccf866cdb121d7152bd2
cargo build --release --locked
cargo test --release --workspace --locked
cargo clippy --workspace --release --locked --all-targets --no-deps -- -D warnings
cargo +1.92.0 check --workspace --locked --all-targets
scratch=$(mktemp -d)
python3 studio-plugin/build.py studio-plugin/HierarchyMembership.luau --output "$scratch/Arbiter.lua"
luau-compile -O2 --null "$scratch/Arbiter.lua"
target/release/arbiter optimize "$scratch/Arbiter.lua" --format json
luau -O2 tests/membership.luau
luau -O2 tests/membership.luau -a emit > "$scratch/fixtures.luau"
luau-compile -O2 --null "$scratch/fixtures.luau"
python3 benches/review.py studio-plugin/HierarchyMembership.luau
python3 benches/profile.py target/release/arbiter
luau -O2 benches/membership.luau
```

Ensure the release Luau binaries are on PATH. The mock review uses the actual packaged plugin. It covers selected and project checks, limits, permissions, stale buffers, a same-name reparent, retries, failed readback, exact restoration and absence of network calls. The membership benchmark compares two algorithms on the same synthetic objects. It also includes an optional [Studio-only native procedure](https://github.com/userchrispo/arbiter-cli/blob/9838e0d4f498a72d9db2767f0f51e283ac0fae02/docs/hierarchy-membership.md). No Studio or device performance was measured here.
