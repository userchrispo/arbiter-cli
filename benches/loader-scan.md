# Scan costs for data modules

Run from the repository root on Linux with Python 3.9+, cc and Cargo. Build the
reference and candidate in separate worktrees with the same compiler using
`cargo build --locked --release --bin arbiter`. Use the actual executable paths.

```sh
python3 benches/loader_scan.py ../reference/target/release/arbiter target/release/arbiter --runs 31
```

The benchmark uses the same C launcher as the [scan benchmarks](README.md).
Each scan starts a new process and sends full JSON through a pipe. It checks
the script count, absence of findings on each timed fixture, and byte equality.
It discards one warmup, alternates order, reports wall median, nearest-rank p95
and p99, population SD, CPU median, median peak RSS and byte counts. There are
100 extra deterministic differential tests of mixed inputs outside timing.
Those compare output with the reference and do not establish detection accuracy.

## Count allocation requests separately

The optional probe requires a Linux linker supporting GNU `--wrap`. It counts
direct malloc, calloc and realloc calls from linked code including process
startup. It omits calls inside dynamic libraries and other allocator APIs.
These counts do not measure bytes, peak memory, or time. Instrumentation is
absent from normal builds. Use separate target directories to avoid overwriting
the timed executables. In Bash, replace `../reference` with a checkout at the
desired baseline.

```bash
work=$(mktemp -d)
cc -O2 -c benches/allocation_counts.c -o "$work/count.o"
count_flags=(-C "link-arg=$work/count.o" -C link-arg=-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc)
cargo rustc --manifest-path ../reference/Cargo.toml --locked --release -p arbiter-cli --bin arbiter --target-dir "$work/base" -- "${count_flags[@]}"
cargo rustc --locked --release -p arbiter-cli --bin arbiter --target-dir "$work/new" -- "${count_flags[@]}"
python3 benches/loader_scan.py "$work/base/release/arbiter" "$work/new/release/arbiter" --count-allocations
```

## Workload boundaries

The repository Studio plugin is real source. The other fixtures are synthetic.
`bare` and `indexed` contain 30,000 fields each and have the same byte length.
Only the latter needs bracket filtering. `vectors` adds quoted keys and
constructor calls. `markers` deliberately includes letters that force the full
normalization path. `quoted` and `symbols` each contain a single long call.

The new ARB-005 filter uses a necessary byte from every current signature.
Whitespace removal, string stripping and ASCII case folding cannot synthesize
a missing marker from this set. New signatures must update the gates and add a
positive test. The normalization path retains three scratch strings for one
script, so capacity can reflect the largest line until that check returns.
The code does not alter syntax verification, rule severity or waiver handling.

## Observations

Linux x86-64, Rust 1.101.0, locked release builds, reference `5b60499`, one
logical CPU, 31 timed pairs. The optional counting run used the same inputs
with separately instrumented binaries. Each count below sums the three
allocation APIs. No timing includes the probe.

| Input | Wall median ms | Wall SD ms | CPU median ms | Median peak KiB | Allocation requests |
| --- | ---: | ---: | ---: | ---: | ---: |
| Studio plugin | 2.504 → 2.602 | 0.655 → 0.315 | 2.342 → 2.438 | 2,856 → 2,680 | 2,741 → 895 |
| Bare fields | 4.334 → 4.226 | 4.702 → 0.948 | 4.183 → 3.931 | 4,044 → 3,832 | 318 → 318 |
| Indexed fields | 17.093 → 4.787 | 3.433 → 1.277 | 16.622 → 4.586 | 4,008 → 3,820 | 180,118 → 318 |
| Vector3 rows | 37.268 → 13.613 | 9.863 → 3.038 | 36.858 → 13.366 | 5,324 → 5,084 | 300,332 → 332 |
| Marker-rich rows | 47.398 → 35.453 | 8.536 → 11.448 | 47.178 → 35.241 | 6,184 → 6,000 | 330,332 → 343 |
| Long quoted line | 9.793 → 9.144 | 4.556 → 6.509 | 9.547 → 8.903 | 5,992 → 4,844 | 327 → 326 |
| Long symbol line | 14.049 → 13.724 | 3.894 → 2.173 | 13.828 → 13.282 | 8,156 → 6,904 | 345 → 344 |

The two largest median gains were 3.57× on indexed fields and 2.74× on
Vector3 rows. Fewer allocator calls do not predict the same reduction in
peak memory. Timing on the plugin and bare-field control did not establish
a speedup, and some p95 times increased. These are scanner measurements
on a shared host, with no claims about Roblox runtime or warm MCP hits.

Use the same relative spelling for both plugin scans. The existing loader
infers service from the supplied path. On this host an absolute path under
`/workspace` can trigger ARB-016, causing extra AST work. The existing
`compare.py` uses an absolute path, so compare only within each harness.
