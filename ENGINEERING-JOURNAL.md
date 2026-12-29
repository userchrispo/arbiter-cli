# 10WH engineering journal

## 2026-12-29 · baseline

- Verified GitHub main and the clean working copy at `5b60499eed6dbf0f4e845ab5e79dc829a9fc9ddf`. The Cloud machine started successfully. Installed rustup minimal, rustfmt and Clippy. Linux x86-64, AMD EPYC 9V74, five visible vCPUs with a four-core quota, 16 GiB cgroup. Used Rust 1.101.0, the locked dependency graph and the workspace release profile. The locked release build took 94 s with other build work running. This is build time, separate from command latency.
- All 33 initial tests passed in `cargo test --release --workspace --locked`. Main binary SHA-256 on this host was `52d3ca97da2bf20694f9c54ab3014893235f2c00813146c0fa7b76b4fa530574`. Preserved it outside the checkout for every comparison.
- Initial A/A using `benches/compare.py` (seven samples per arm, other build work active) gave medians of 4.96/4.90 ms for the plugin, 10.54/9.08 for the demo, 4.07/4.55 for the clean catalog, and 28.53/29.22 for 4,000 findings. Unchanged MCP catalog replies took 0.141/0.145 ms. These estimate variation and exercise the existing checks.
- Synthetic patch preview, 25/100/400 independent lines, scaled from 2.75 to 15.1 to 197 ms in a three-run pilot. The corresponding scan took 1.59/2.11/3.52 ms. Investigate per-step parsing and require identical previews.
- Source review found that only one single-file MCP result can be reused. A whole Rojo tree pays again on every request. The plugin talks to a separate localhost service absent from this repository. Its trace recorder does not measure frame intervals. The CLI lacks a consumer for documented Studio Script Profiler v2 exports. Keep the new workflow independent of that service.
- Worktree ownership for the first wave covers MCP edits, Studio interval capture, Luau static diagnostics, Script Profiler import and the evidence record. Reviewers must distinguish changed output, changed workload and real savings.
