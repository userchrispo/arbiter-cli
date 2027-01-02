# Editing a Rojo source tree over MCP

`scan_place` and `check_ledger` used to analyze every script again after every
directory save. The single-file response cache did not apply. The new cache
remembers **raw per-script findings and discovered handlers**, including an
empty result for a clean module. The server still walks and reads every file
and returns the full report.

## Reproduce

Build both commits in separate checkouts with the same Rust compiler. Run
`cargo build --locked --release --bin arbiter` in each. From this checkout,
set `before` to the absolute path of the release binary from `5b60499` and run
the following with Python 3.9+ on Linux. Unset `ARBITER_MCP_NO_CACHE` first.

```sh
after="$PWD/target/release/arbiter"
python3 benches/mcp_edits.py "$before" "$after" --runs 21 --ledger --check
python3 benches/mcp_edits.py "$before" "$after" --runs 21 --ledger --check --scripts 1024 --rows 32
python3 benches/mcp_edits.py "$before" "$after" --runs 21 --ledger --check --rows 512
python3 benches/mcp_edits.py "$before" "$after" --runs 21 --ledger --check --handler-stride 1
python3 benches/mcp_edits.py "$before" "$after" --runs 21 --ledger --check --scripts 128 --handler-stride 1 --handler-rows 100
python3 benches/mcp_edits.py "$before" "$after" --runs 15 --ledger --check --scripts 128 --handler-stride 1 --handler-rows 400
python3 benches/mcp_edits.py "$before" "$after" --sessions 11 --runs 1 --ledger
python3 benches/mcp_edits.py "$before" "$after" --runs 251 --scripts 32 --rows 8 --ledger --check
```

These are **synthetic source trees**. The 256-script default mixes server
handlers, client scripts and generated data modules. Every 16th script is a handler
that exercises the existing ARB-001 rule. `--rows` controls the size of
each data module. `--handler-stride 1` puts a flagged handler in every file.
`--handler-rows 100` places a 100-entry price table inside each handler
script, making syntax verification expensive. No game code runs.

Each session starts two servers and sends the same paths and request IDs to
both. After the first request, each iteration checks unchanged input,
changes one handler without changing file size or modification time,
changes eight other files including their lengths, and optionally asks for
the ledger. It alternates the first binary **within each scenario**. It also
checks SARIF, a schema-only edit, adding a custom sanitizer and removing it.
Any nonidentical reply bytes, error, incorrect script count or failed
fixture check stops the run. `--check` additionally flags a median regression
above 1.25 times the reference plus 1 ms for unchanged, one or eight edits.

Wall time covers writing a request on an existing pipe through receiving its
complete reply. It excludes saving files, client JSON parsing, validation and
launching the process. The first request can include some startup time.
The script reports medians, population standard deviation and nearest-rank
p95/p99. In 21 measurements, p99 is the maximum. CPU uses the single server
thread's Linux `/proc/PID/schedstat` runtime. VmHWM measures peak RSS of the
whole server session. File data is generally warm in the OS cache.

## Measurements

Linux x86-64, AMD EPYC 9V74, Rust 1.101.0 release, `5b60499` → this
branch. The driver and both servers shared one logical CPU
(`taskset -c 2` on this host). All replies were byte-identical. The table
uses a single session of 21 pairs per workload, except 15 pairs for the
400-row stress test. Times are milliseconds after one equal-length edit.

| Synthetic input | Wall median | Speedup | Wall SD | CPU median | Session peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 mixed, 64 rows | 20.670 → 6.577 | 3.14× | 5.337 → 1.830 | 20.459 → 6.396 | 5,396 → 5,244 |
| 1,024 mixed, 32 rows | 34.951 → 13.086 | 2.67× | 8.441 → 48.957 | 34.608 → 12.689 | 6,752 → 6,800 |
| 256 mixed, 512 rows | 83.174 → 8.739 | 9.52× | 28.898 → 3.298 | 83.056 → 8.601 | 10,224 → 10,280 |
| 256 tiny handlers | 11.369 → 7.013 | 1.62× | 4.408 → 13.457 | 10.162 → 5.880 | 7,076 → 7,616 |
| 128 handlers, 100 rows | 45.433 → 4.581 | 9.92× | 20.399 → 3.056 | 44.700 → 3.996 | 6,060 → 6,224 |
| 128 handlers, 400 rows | 176.002 → 7.405 | 23.77× | 27.303 → 2.698 | 175.461 → 6.728 | 7,060 → 7,188 |

The last case deliberately stresses AST verification, with 1,188,897 bytes
across scripts and 208,988 bytes per median JSON reply. Eight simultaneous
edits took 180.889 → 19.664 ms. An immediate ledger request on that saved
state took 180.158 → 4.391 ms. This last measurement reuses unchanged input.
For the 1,024-script tree, eight edits took 34.285 → 14.681 ms.
Re-reading many small files and writing large responses still cost time.

**Misses and tails matter.** In 11 fresh sessions with the default mix, the
median first request increased from 12.047 to 14.884 ms. A sanitizer change
took 11.344 → 13.515 ms. A miss pays for both analysis and cache population.
In the 1,024-script case the p95 dropped from 49.883 to 23.154 ms but the
maximum increased from 65.411 to 243.733 ms. This shared host showed
substantial variability. No general tail-latency or memory reduction is
established. A separate 1,017-request session on 32 small scripts, including
251 one-file edits, passed the equivalence and regression checks.

## Reuse boundaries and tradeoffs

BLAKE3 covers every field of the freshly loaded script. A configuration
fingerprint change clears the directory cache. Slots follow the sorted
project order. Inserts, renames and deletions can cause later misses.
Directory results rely on script checks being independent of siblings.
If a future rule reads other scripts, move it outside the cache or include
its dependencies in invalidation. Blink and Zap discovery, waiver application
with today's UTC date, sorting and ledger construction always run again.

One session retains at most 25,000 slots plus 256 KiB of encoded results
(16 KiB per script). Slots hold a digest and owned byte-slice metadata.
While replacing entries, old and new payloads can temporarily coexist.
Scan memory, response size and allocator overhead are outside these limits. Large results, non-UTF-8 paths and scripts flagged
by ARB-010 bypass storage. Cached excerpts can still contain private data.
See [editor integration](../docs/cli.md#editor-integration) for the opt-out.

Two alternatives were rejected. Keeping exact copies of clean scripts
increased peak RSS by 2,704 KiB on a 2.81 MB tree. Retaining only empty
results with fingerprints avoided that growth but gave no improvement
for an all-handler project (12.0 to 12.3 ms over 11 paired one-file edits).
Caching raw handler and finding data also helps after a format change or
ledger request. Reusing complete formatted directory reports would require
additional invalidation for waivers and would miss after any edit.
