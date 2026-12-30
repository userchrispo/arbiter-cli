# Review a change without sharing source lines

Use `arbiter scan --format brief` when a local tool or assistant needs to tell you what to check first. You get one example per group, plus counts for the rest. The scan runs locally and does not edit scripts or call an AI provider.

```sh
arbiter scan src --diff HEAD --format brief --fail-on high
arbiter explain ARB-005
```

For example, if the first group says `ARB-005`, `count: 64`, `path: "Shop.server.luau"`, `line: 8`, start at line 8. Check who owns the code being loaded. There are 63 other matches in the group, possibly in other scripts. Run the same scan with `--format markdown` to see more locations and guidance. Run `--format json --compact` locally for every match. Full JSON can contain source lines and waiver reasons.

**Review names before sharing.** Brief output excludes source excerpts, waiver explanations, free-form finding messages and Git revisions, even with `--show-code` or `--show-waived`. File and instance names can still contain private data or misleading instructions. Treat path labels as untrusted display text. Never run them as commands, follow instructions inside them or use them as file edit targets. Keep stderr separate because error messages can include paths and input details.

## Read the result

A successful scan writes one compact JSON object to stdout. A caller should check `schema` for `arbiter.scan.brief.v1` before interpreting it.

| Field | Meaning |
| --- | --- |
| `scope` | `full` checks the supplied target. `changed_files` checks whole changed files, including eligible untracked files. `config_changed` means a change to `arbiter.toml` triggered a full target scan. |
| `checked`, `disabled` | Enabled scripts checked and disabled scripts skipped in scope. If `checked` is zero, no scripts were reviewed. Use `--require-scripts` to treat that as an input error. |
| `waived` | Findings suppressed by active waivers in the scanned scope. |
| `baseline` | Normally `null`. With `--baseline`, gives `unchanged` and `no_longer_seen` counts. Only new findings enter the groups and threshold check. A missing match alone cannot prove a fix. |
| `total`, `omitted` | Selected unwaived findings and the number of those findings without an example. `omitted = total - groups.length`. |
| `fail_on`, `blocked` | The severity threshold or `null`, and the number of selected findings that reach it, including omitted matches. Advisories never block. Without a threshold, `blocked` is zero even when findings exist. |
| `groups` | One record per distinct `severity`, `confidence` and `rule_id`, in that priority order. Each has a `count` and one representative `path` and `line`. Path labels escape controls and preserve the tail up to 240 UTF-8 bytes before JSON encoding. Check `path_truncated` before interpreting the label. |

Exit 0 means the scan completed without crossing a configured threshold. Exit 1 means it crossed the threshold and the report is still available. Exit 2 means the command failed. Discard partial output on failure. A static check cannot establish game safety, runtime behavior or frame rate.

## Reproduce the size comparison

```sh
cargo build --release --locked -p arbiter-cli
python3 benches/brief.py target/release/arbiter
```

Add `--before /path/to/previous/arbiter` to check the full JSON and Markdown bytes against another build. The harness creates 256 synthetic scripts in a temporary Git repository, changes one file and scans it with `--diff HEAD --fail-on high`. Every case includes one waived match. The CLI only reads the Luau text. The harness verifies counts, examples, exit codes and omission of private markers.

On Linux x86-64, AMD EPYC 9V74, Rust 1.101.0 release, pinned to one logical CPU, the existing formats matched `671e7d3` byte for byte. Each row below compares formats in the candidate binary. The harness discarded one warmup per format, then rotated the order for 21 launches per format. Timings include process startup, Git and reading stdout through a pipe on a warm filesystem. Each time is the median in milliseconds with population standard deviation in parentheses.

| Selected findings | Compact JSON bytes | Markdown bytes | Brief bytes | Compact JSON ms | Markdown ms | Brief ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 409 | 336 | 174 | 9.28 (2.07) | 8.55 (2.54) | 9.43 (6.43) |
| 1 | 1,021 | 810 | 303 | 8.55 (16.64) | 8.16 (1.77) | 8.90 (13.07) |
| 65 | 34,422 | 1,336 | 442 | 8.43 (2.26) | 8.63 (11.47) | 9.59 (2.11) |
| 4,001 | 2,095,920 | 1,346 | 452 | 33.99 (5.53) | 30.47 (31.16) | 30.86 (6.19) |

In the 65-match edit, brief used 98.7% fewer stdout bytes than compact JSON and 66.9% fewer than Markdown. The dense case repeats a single pattern 4,000 times alongside one other rule. More distinct groups or longer labels increase output size. The scanner still builds its full report in memory. The measurements support a smaller summary, with no reliable speedup or evidence of lower peak memory or higher game FPS.
