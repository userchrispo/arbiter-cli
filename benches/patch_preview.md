# Merged preview performance

A script ending with many numeric imports can produce one ARB-005 per statement. The original merged preview rewrote and parsed a full copy after each proposal. It also parsed the last accepted copy again. For a growing list of short imports, that work grew roughly quadratically.

## Reproduce

On Linux with Python 3.9+, cc and Rust, build the reference at `5b60499` in a separate worktree. From this checkout's root, run

```sh
cargo build --locked --release --bin arbiter
python3 benches/patch_preview.py ../reference/target/release/arbiter target/release/arbiter --runs 15 --check-apply
```

The script times the complete `patch` command, including process launch, file loading, scan, verification, unified diff and writing to a pipe. It discards one warmup per binary, alternates order and checks identical output bytes and unchanged files. The metrics include median, population standard deviation, nearest-rank p95 and p99 wall times, median CPU and median peak resident memory from `measure.c`. With 15 runs both tail quantiles are the observed maximum.

`--check-apply` additionally compares preview bytes, application reports, stderr and final file contents using 480 generated scripts in a fresh temporary folder. This step is outside the timing. It never invokes Luau. The mixed cases cover missing final newlines, CRLF, semicolons, nested calls, comments, invalid intermediate patches, ignored lines and malformed syntax.

## Eligibility and limits

- A candidate needs at least four verified ARB-005 findings for the script and no other rule. They must correspond one-to-one to a suffix of top-level statements, each occupying a complete line. Each statement must be a direct `require(number)` call or an assignment whose only right-hand expression is that call.
- The original AST determines eligibility. Removing each suffix statement bottom-up leaves the remaining statements in place, followed only by EOF or the block's final return. This property matters because a valid final parse alone could conceal invalid intermediate edits. The merged output must parse independently. Ambiguous cases retain the original sequential checks, which can still take quadratic time. Unsuccessful candidates may pay for an extra parse.
- `patch --json` still produces separate proposals. This optimization covers merged `patch` previews and the proposal generation phase of explicit application. File preflight, staging, final syntax revalidation and replacement are unchanged.
- A quarantine can break a game that depends on the removed import. Review every diff and test behavior before applying any suggestion. Use version control for recovery. No speedup in the Roblox runtime is implied.

## Measured merged previews

Linux x86-64 on the shared AMD EPYC 9V74 host, pinned to one logical CPU with Rust 1.101.0 and locked release builds. Each row compares 15 measured CLI invocations per binary against `5b60499`. Wall, CPU and peak RSS are medians. SD is the population standard deviation of wall times. The plugin case uses the repository plugin source. Other cases are synthetic. Small differences on the controls are noisy.

| Input | Wall ms (SD) before → after | CPU ms before → after | Peak KiB before → after | Wall ratio |
| --- | ---: | ---: | ---: | ---: |
| plugin | 2.742 (6.19) → 2.634 (1.542) | 2.201 → 2.252 | 3112 → 3132 | 1.04× |
| single | 1.583 (2.289) → 1.546 (0.17) | 1.457 → 1.409 | 3624 → 3740 | 1.02× |
| assigned-25 | 5.13 (8.795) → 2.741 (3.009) | 4.441 → 2.387 | 3988 → 4012 | 1.87× |
| assigned-100 | 38.822 (16.855) → 4.362 (5.949) | 33.55 → 4.038 | 4804 → 4788 | 8.90× |
| assigned-400 | 522.114 (65.662) → 10.187 (4.533) | 519.474 → 9.97 | 7988 → 7836 | 51.25× |
| standalone-400 | 227.138 (29.349) → 6.965 (9.509) | 226.749 → 6.816 | 5540 → 5616 | 32.61× |
| continuations-25 | 4.387 (0.739) → 4.55 (1.452) | 4.234 → 4.375 | 3944 → 3996 | 0.96× |
| nested-25 | 2.89 (2.021) → 2.72 (1.367) | 2.77 → 2.604 | 3944 → 3932 | 1.06× |
