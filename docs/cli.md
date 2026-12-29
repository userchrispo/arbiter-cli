# Arbiter CLI reference

[Start with the walkthrough](../README.md) · [Read a real sample report](example.md) · [Compare builds](../benches/README.md)

## Choose a target

| Your project | Example | Scope |
| --- | --- | --- |
| A script | `arbiter scan Shop.server.luau` | Just this file. The filename and path inform the script context. |
| A Rojo project | `arbiter scan src` | Source files under this directory. Pass the directory, not the project manifest. |
| A Studio place | `arbiter scan "My Game.rbxl"` | Scripts in the saved place, including their instance paths. XML `.rbxlx` also works. |
| A saved model | `arbiter scan Tree.rbxm` | Scripts in the saved model. XML `.rbxmx` also works. |

Save changes before scanning. A directory scan walks `.luau`, `.lua`, `.blink` and `.zap` files. It does not open nested places or models or resolve a Rojo project's full mapping. It skips `.git`, `node_modules`, `target`, `Packages`, `ServerPackages`, `DevPackages`, `luau_packages` and `roblox_packages`. It stops with an error beyond 32 levels, 250,000 files or 25,000 sources. A full walk does not use `.gitignore`.

A folder containing only a saved place can yield zero scripts. Pass the place itself. Add `--require-scripts` when an empty result should fail your workflow. Disabled scripts count toward the legacy JSON field `scripts_scanned` but the rule checks skip them. Human and Markdown summaries separate checked and disabled scripts.

### How source paths affect Workspace review

ARB-016 uses a case-insensitive `Workspace` folder as a hint for server scripts. `Workspace/Spawn.server.lua` qualifies. `WorkspaceDebug.server.lua` and `MyWorkspace/Spawn.server.lua` alone do not. A directory scan considers the selected folder itself and folders beneath it. Choose the project root to include all relevant folder names.

For one file, run Arbiter or start the MCP server at the root of your checkout. If that working directory has a regular `.git` file or directory, or a regular `default.project.json` file, an absolute target inside the project ignores a host folder like `/workspace/` **above** this root. Arbiter checks marker metadata only. It keeps a root itself named `Workspace` and does not search for markers in other folders. Relative paths use the supplied folders and the working directory's own name.

These are heuristics. Marker contents are unchecked. Symlinked markers, parent traversal (`..`), an unmarked working directory, alternate path spellings or launching from a subdirectory can give different results. Mixed `Workspace` and replication hints can trigger both checks even if a single-file finding shows an inferred `ReplicatedStorage` path. Review the saved place to confirm actual instance ancestry. Review existing baselines on upgrade since inferred paths and rule counts can change.

## Read a finding

```sh
arbiter rules
arbiter explain ARB-007
arbiter scan src --show-code --show-waived
arbiter ledger src
```

Start at the script and line in the result. `explain` gives a plain-language reason, a suggested review and a verification step. A helper elsewhere may already address the warning. Check the surrounding code before changing it.

`ledger` groups findings by the script containing a recognized interaction. Several handlers in one script may share a flag. The JSON status `VerifiedSafe` means no matching finding. It offers no runtime guarantee. `ledger --strict` exits 1 when the ledger contains an unresolved entry.

## Baselines

A baseline lets you take on a project with a backlog and make the next edit without accepting new warnings by accident.

```sh
arbiter baseline src --out before.json
# Edit and save the game.
arbiter scan src --baseline before.json --fail-on high
arbiter scan src --baseline before.json --format json --compact
```

- Use the same target spelling, directory layout, configuration and Arbiter version for both runs. A baseline comparison requires at least one enabled script. You cannot combine it with `--diff`.
- `--out` creates a new file and refuses to overwrite an existing one. Omit it to write JSON to standard output. Store the snapshot outside your script files. Keep the approved copy under review so a change cannot quietly reset its own check.
- The snapshot contains a schema version, target name, source format and sorted BLAKE3 fingerprints. The input to each fingerprint includes the rule ID, project-relative or instance path, severity, confidence, target parameter and trimmed source excerpt. No raw excerpts or waiver notes are saved. Treat the snapshot as project metadata.
- Line numbers are excluded. Inserting blank lines usually keeps the match. Changing a path or the flagged line can produce a new match. Identical occurrences count separately where the rule reports them. If two occurrences are indistinguishable, the first consumes the earlier match.
- The tool checks the target name and format. Two folders called `src` can still represent different games. A snapshot is a comparison aid, not a project identity check. `no longer seen` includes deleted, edited, disabled and newly waived code. It does not prove a fix.
- Only newly reported findings count toward the threshold. Previously reported findings may still be important. Run `arbiter scan src` periodically to review the entire backlog.

## Git changes

```sh
arbiter scan src --diff HEAD
arbiter scan src --diff origin/main --fail-on high --format sarif > arbiter.sarif
```

Use a locally available base commit. Arbiter compares that revision with the working tree, including staged, unstaged and non-ignored untracked files. It checks **whole changed files**. An older warning in an edited file can fail the threshold. For an edited place, pass the file directly to check all its scripts.

Deleted files have no current source to scan. Changing the target's `arbiter.toml` triggers a full scan. Directory traversal still checks limits, but Arbiter skips reading unchanged sources when filtering a directory. Run a full scan to include dependencies outside the change.

## Reports and exit codes

| Output | Intended use | Contents |
| --- | --- | --- |
| Default | Terminal review | Locations, reasons and next steps. `--show-code` includes source lines except for ARB-010. `--show-waived` includes waiver details. |
| `--format markdown` | Review brief or CI summary | All selected rule groups, up to three locations per rule, omitted counts and suggested checks. Paths may be shortened. No code excerpts or waiver notes. |
| `--format json` | Editors and tools | Full findings, source excerpts, paths, waiver details and ledger. With a baseline, `baseline.new_finding_indices` gives zero-based indices into the full `findings` array, alongside `unchanged` and `no_longer_seen` counts. |
| `--format sarif` | Compatible reporting tools | SARIF 2.1.0 results. A baseline adds `baselineState` of `new` or `unchanged` to each current result. |

Use `--compact` with JSON or SARIF to reduce whitespace. Only human and Markdown output limit the list to new findings during a comparison. The ledger and machine-readable results retain all current findings in scope. Full JSON can contain private code and credentials. Review paths, instance names and any sensitive data before sharing reports.

| Scan exit | Meaning |
| --- | --- |
| 0 | Completed without reaching the requested threshold. With no threshold, any number of findings can exit 0. Empty diffs normally exit 0. |
| 1 | An unwaived, non-advisory finding met the threshold. The report is still written. |
| 2 | Invalid arguments, input, baseline, revision, traversal or output error. Includes no enabled scripts when using `--require-scripts` or a baseline. |

Choose `--fail-on medium`, `high` or `critical`. Higher severity findings count too. `--fail-on-critical` is an alias for `--fail-on critical`.

## GitHub Actions

**Starting from a Roblox repository?** Copy [arbiter.yml](../examples/arbiter.yml) into `.github/workflows/arbiter.yml` in your game repository. Set `ARBITER_TARGET` to your source directory or a saved place or model that is checked into Git. It defaults to `src`. The workflow runs on pull requests and can also be started manually from the Actions tab once it is on your default branch.

The example uses read-only repository permissions, installs a pinned CLI revision and writes the review to the job summary. It checks the entire target, including pre-existing warnings. A missing target or zero enabled scripts fails the job, which helps catch a misconfigured path. The report includes script and instance names, so check your repository visibility before using it. To update the CLI, replace the commit after `--rev` with a revision you have reviewed.

**Already have a workflow?** With your game checked out and Arbiter installed on the runner, add this step to an existing job. Set the path to match your repository.

```yaml
- name: Review Roblox scripts
  shell: bash
  run: arbiter scan src --require-scripts --fail-on high --format markdown >> "$GITHUB_STEP_SUMMARY"
```

GitHub renders the [job summary](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#adding-a-job-summary) even if the threshold causes the command to fail. For a large backlog, supply `--baseline` with a trusted snapshot from the base revision. For a changed-file check, fetch the base revision and use `--diff`. Omit `--require-scripts` if documentation-only changes should pass.

## Editor integration

Send UTF-8 JSON with one message per line. Arbiter accepts up to 1 MiB
(1,048,576 bytes) before the line feed, counting any carriage return. This
limit applies to the request envelope. Pass paths to large files as usual.
An oversized line gets a JSON-RPC server error (`-32000`). Invalid UTF-8
or malformed JSON gets a parse error (`-32700`). These errors have a null
ID. The server consumes the line through its delimiter or EOF and can
process the next message. If a client disconnects without closing the
input pipe, restart that client and its server.

For an MCP client that accepts an `mcpServers` object, point it at the installed executable. The process communicates over standard input and output. Use an absolute executable path if the editor cannot find `arbiter`.

```json
{
  "mcpServers": {
    "arbiter": {
      "command": "arbiter",
      "args": ["mcp"]
    }
  }
}
```

For a counts-only status check after saving, first confirm that `tools/list`
advertises the boolean `summary` property on `scan_place`. Earlier servers may
ignore unknown arguments and return a full report with private data. Send these
tool arguments to a supported server.

```json
{"path":"src","summary":true}
```

Check for a tool error before parsing the text as JSON. Require
`schema` to equal `arbiter.scan-summary.v1`. Read `finding_count`, `by_severity`
and `by_rule` for active findings. Missing map keys count as zero.
`unverified_count` counts active findings whose script did not pass syntax
verification. `waived_count` and `waived_by_rule` are separate. The same
`scripts_scanned`, `remotes_discovered` and `coverage_ledger` totals as in the
full report describe scope. A resolved ledger can coexist with findings outside
the tracked surfaces. A zero count alone cannot establish safety.

The server performs a fresh full scan for this view and sends only counts and
ledger status on success. This bypasses cached work and may use more server CPU
than a cached full response. Paths still appear in requests and may appear in
errors. For individual findings or SARIF, omit
`summary`. A non-boolean value or `true` with any format except JSON is an error.
Compare full reports locally to tell whether a finding moved or was replaced
without changing the count.

Ask the editor to run `scan_place` on a saved script, explain a rule and repeat the scan after editing. If the editor uses a cloud model, its own data-sharing settings apply to any results it sends to that model. The CLI's baseline and Markdown options run in the terminal.

A running MCP server revalidates the path and reloads the input on every
request. Try `scan_place` on your source directory, save a script, then call
`scan_place` and `check_ledger` again on that directory in the same session.

- For a single Luau file with default configuration, `scan_place` can reuse the
  last response when the full graph and format match. The limits are 1 MiB of
  source and 256 KiB of response text.
- For a directory, the two tools share [per-script results](../benches/mcp-edits.md).
  The server compares BLAKE3 fingerprints of the loaded source and script metadata.
  Changing the parsed configuration invalidates the entire directory cache.
  Schema discovery, waiver expiry, report ordering and the ledger run again.
  The server retains up to 25,000 slots and 256 KiB of encoded findings and
  handlers in total, with a 16 KiB limit per script. Paths, excerpts and
  parameters can be sensitive. The directory cache skips scripts flagged
  by ARB-010. Other entries may still contain private information.
- Switching between file and directory scans replaces the previous cache.
  Place and model files always get full analysis. Closing the server drops
  both caches. Set `ARBITER_MCP_NO_CACHE=1` before starting `arbiter mcp` to
  disable both. Remove the variable and restart to enable caching again.

## Auditing exceptions

Put a line comment directly above the relevant line or at its end.

```luau
-- arbiter-ignore ARB-007: legacy prompt tracked in UI-42 expires=2027-06-01
local answer = Prompt:InvokeClient(player)
```

Only Luau line comments count. Strings and block comments cannot waive findings.
Use the exact rule ID. A trailing comment applies only to its own line.
The optional final `expires=YYYY-MM-DD` is inclusive through that UTC date.
An invalid or expired date keeps the finding visible. Omitting the field
makes the waiver permanent. Use `--show-waived` for human output or inspect
`waived_findings` in JSON. Single-file MCP response caching skips documents containing directives. Directory scans apply directives to raw findings on each request.

## Applying fixes

Review `arbiter patch path/to/src` before running `arbiter patch path/to/src --apply`.
The apply command regenerates proposals from current files. It preserves
line endings outside each edit and refuses stale, read-only or symlinked
targets. On Unix it also rejects files with multiple hard links. The patcher checks
source bytes against the in-memory proposal, stages the batch beside the
destinations and checks again before each replacement. An individual rename
is atomic. A later filesystem failure can still leave earlier files updated.
Review the diff and rerun the scan. Syntax verification cannot validate game
behavior. Saved places and models require Studio for edits.

## Development

Use Rust 1.92.0 and Git. Run the following from the checkout root.

```sh
cargo build --locked --bin arbiter
cargo test --workspace --locked
cargo clippy --locked -p arbiter-cli --all-targets --no-deps -- -D warnings
cargo build --release --locked --bin arbiter
```

| Component | Responsibility |
| --- | --- |
| `crates/arbiter-dom` | Read saved files and source trees into the project graph. |
| `crates/arbiter-adapters` | Recognize interactions and framework callbacks. |
| `crates/arbiter-taint` | Run the 18 rules and produce findings, the ledger and SARIF. |
| `crates/arbiter-patcher` | Build and syntax-check proposed edits. |
| `crates/arbiter-cli` | Select the scan scope, compare snapshots, explain rules and format reports. |
| `crates/arbiter-mcp` | Serve editor tools over standard input and output. |
| `crates/arbiter-fuzzer` | Existing test harness support. |
| `studio-plugin` | Connect Studio to the local bridge. |

For timing methodology, previous results and scripts, see the [benchmark guide](../benches/README.md).
