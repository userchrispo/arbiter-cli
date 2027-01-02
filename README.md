# Arbiter

**Check your game in Studio and review Luau after every edit.** Arbiter runs 37 local checks on a saved Studio place, a model, a source folder or a single script. It points to the script and line, explains what could go wrong, and gives you a way to test the change.

Say an assistant adds a “Ready” popup. In a quick playtest, the popup appears. But does the server need to wait for the client to reply before starting the round?

```text
[High · ARB-007 · static check] Notice.server.luau:1
  Does the server need a reply?
  InvokeClient waits for the client code to return. A notification can stall the server task that sent it.
```

[See a sample report](docs/example.md) · [Try the before-and-after example](#try-it-on-one-line) · [CLI reference](docs/cli.md) · [GitHub Actions](docs/cli.md#github-actions) · [Benchmarks](benches/README.md) · [Security rules](docs/security-engine.md)

## Compare playtests in Studio

Use [the Studio dashboard](https://github.com/userchrispo/arbiter-cli/blob/e29b3d1c016b7aff5d79b1e4787e20b362abd48b/docs/profile.md) without a terminal. Put **Arbiter.lua** in Studio’s **Plugins Folder** and restart Studio. Keep it outside the game. Leave the optional Studio bridge unpaired.

1. Open a saved copy of the game, click Play, open **Arbiter** and **Record playtest**. Open a shop or take a short walk. Wait for **Cancel** to change to **Stop and review**. Finish your action, stop and select **Save as Before**.
2. Stop Play. Make one edit. The [optional bundle](GAME-OPTIMIZATION.md#try-the-studio-optimizer) checks five kinds of repeated work in player scripts. Choose **Optimize**, then **Check scripts**. Review why a change might help and how to test it. You decide whether to apply it.
3. **Record again** under the same conditions. Compare frame rate and the tallest bars for pauses. If either run lacks client render data, the large numbers compare update times instead. Check motion, controls and effects before keeping the edit.

![Wide dashboard with synthetic sample data](https://raw.githubusercontent.com/userchrispo/arbiter-cli/e29b3d1c016b7aff5d79b1e4787e20b362abd48b/docs/playtest-comparison.png)

*Simulated layout with synthetic inputs. No game FPS improvement has been measured.* Use the [standalone recorder](https://github.com/userchrispo/arbiter-cli/blob/e29b3d1c016b7aff5d79b1e4787e20b362abd48b/studio-plugin/ArbiterPlugin.server.luau) from PR #5 for recording without game edits. Save its raw text as **Arbiter.lua**. The [full build](BENCHMARKS.md#build-and-check-the-five-rule-kit) adds five review rules and a **Game activity** view. The view can show how long physics steps took and how many drawing requests the game made.

### Ask about a playtest

Select **Ask AI** and copy the question into any chat. You can review results and edit suggestions without connecting an account. For a direct connection, use Python 3.10+ with Tk and open **Arbiter AI** in the kit's **AI** folder.

- **[In Claude or Antigravity](https://github.com/userchrispo/arbiter-cli/blob/ad36101059903492cee9716b4fe1a0869fcc5d68/docs/studio-setup.md)** lets you use your existing app. Choose its settings file, check the preview and confirm. After restarting the app, paste the pairing request into your chat. In Studio, connect with the private code and share the question. Read the answer in that chat. [Manual setup and Claude Code](https://github.com/userchrispo/arbiter-cli/blob/1e96dbdf34463069308eb56cd3881648957e3353/docs/studio-mcp.md).
- **[In Roblox Studio](https://github.com/userchrispo/arbiter-cli/blob/5e37e0f7c0f8cff27577b23afc17b90f1e209ff7/docs/ai-helper.md)** displays a reply from Claude, OpenAI or your installed Ollama model. Put any provider key in the helper. Only the temporary code goes in Studio.

Each question is yours to review before sending. Services can charge you and retain shared text. Arbiter never executes an AI reply. Native Studio and AI client testing is still required.

## Find the cost of an edit

The [10WH performance work](10WH-LEADERBOARD.md) is split across independent pull requests. Check `arbiter --help` to see which commands are present in your build. The performance commands are read-only. They do not change animations, game logic or graphics settings.

| What you have | Try | What you learn |
| --- | --- | --- |
| Changed Luau files | [`arbiter optimize src --diff HEAD`](https://github.com/userchrispo/arbiter-cli/pull/6) | Which calls inside frame callbacks deserve profiling |
| Two **Script Profiler** exports | [`arbiter hotspots after.json --baseline before.json --growth`](https://github.com/userchrispo/arbiter-cli/pull/4) | Which matched functions used more sampled CPU per recorded second |
| Two **Arbiter Heartbeat** captures | [`arbiter profile after.json --baseline before.json --max-p95-increase-ms 1`](https://github.com/userchrispo/arbiter-cli/pull/5) | Whether the observed p95 interval increased by more than 1 ms |

[Follow a playtest investigation](GAME-OPTIMIZATION.md) · [Performance and tradeoffs](PERFORMANCE.md) · [Reproduce the benchmarks](BENCHMARKS.md) · [Architecture](ARCHITECTURE.md) · [Sources](RESEARCH.md) · [Roadmap](ROADMAP.md) · [Engineering journal](ENGINEERING-JOURNAL.md)

## When to use it

| What just changed? | Run | What to review |
| --- | --- | --- |
| An assistant edited your shop or trading system | `arbiter scan src --diff HEAD` | Look at the affected scripts. Does the server decide the price and grant the item once? |
| You saved a place after importing a model | `arbiter scan MyGame.rbxl` | Check where new scripts live and whether you recognize their dependencies. |
| You inherited a project with existing warnings | `arbiter baseline src -o before.json` | Save the starting point. After editing, [check only new findings](#did-this-edit-introduce-a-warning). |
| You want a second opinion on a change | `arbiter scan src --format markdown` | Share a short list of locations, review steps and playtests without pasting source lines. |

### Why use it alongside AI?

An assistant can explain why a shop gives a discount, write the UI and reason about your design. Give Arbiter the actual saved files and it runs the same checks on every edit, including scripts outside your conversation. You can compare two revisions, require a threshold in CI and reproduce a result on a teammate’s machine given the same inputs, version and active waivers.

`arbiter scan` runs locally without an API key, a model call or a running Studio session. It does not execute the game. A warning is a reason to read the code. A clean report can still miss bugs, including a discount that uses the wrong price.

## Install

Install [Rust and Cargo](https://rustup.rs/) and Git. The original project uses Rust 1.92.0. The combined proposals passed a build check with 1.92.0 and release tests with 1.101.0. Run these commands in a terminal.

```sh
cargo install --locked --git https://github.com/userchrispo/arbiter-cli arbiter-cli
arbiter --version
```

**Prefer to review pull requests on GitHub?** [Copy this workflow](docs/cli.md#github-actions) into your game repository. Open the Actions run for each pull request to see the results.

**Using Studio?** Save a local copy and pass the file itself, for example `arbiter scan "My Game.rbxl"`. A folder scan checks Luau source files and skips nested place and model files. For Rojo, pass the source directory, such as `src`.

**No game handy?** Try the included sample in an empty directory. Use a fresh filename. The scans and patch preview leave the sample unchanged.

```sh
arbiter init-demo PetPlaza.rbxl
arbiter scan PetPlaza.rbxl
arbiter patch PetPlaza.rbxl
```

### Build or troubleshoot a proposed change

The install command above follows the repository default. To try a specific pull request, review it first and check out that revision. For example, in a clean clone with the GitHub repository as `origin`, build the CPU importer locally.

```sh
git fetch origin pull/4/head
git worktree add --detach ../arbiter-cpu-review FETCH_HEAD
cd ../arbiter-cpu-review
cargo build --release --locked --bin arbiter
./target/release/arbiter hotspots examples/cpu-after.json --baseline examples/cpu-before.json --growth
```

Expect `updateSigns` at `Workspace.Track:31` with a **+5 ms/s** change on this synthetic pair. On Windows use `.\target\release\arbiter.exe`. If the installed command differs, check `which arbiter` or PowerShell `Get-Command arbiter` and run the built binary directly. Install a current stable Rust toolchain if Cargo cannot read the lockfile.

For an input error, check the target, configuration and capture type. The two JSON capture formats are distinct. The optional Heartbeat recorder works without pairing. Leave the legacy bridge off for profiling. It expects a separate service absent from this repository.

## Try it on one line

In a scratch folder, save this single line as `Notice.server.luau`. This is a static check of a snippet, so you can run it without creating any Studio objects.

```luau
Notice:InvokeClient(player, "Ready")
```

```sh
arbiter scan Notice.server.luau --fail-on high
arbiter explain ARB-007
```

The first command reports **ARB-007** and exits **1**. For a notice that needs no reply, replace the line with this version and rerun the scan.

```luau
Notice:FireClient(player, "Ready")
```

The same check now exits **0**. In the actual game, change `Notice` to a `RemoteEvent` and connect the receiving code to `OnClientEvent`. Changing a method name alone would leave a broken feature. If the game needs a reply, decide how to handle a timeout instead.

Use [Studio’s client and server views](https://create.roblox.com/docs/studio/testing-modes) to check that the player sees the popup once and the round starts on time. Roblox documents the behavior of [events and callbacks](https://create.roblox.com/docs/scripting/events/remote).

## Did this edit introduce a warning?

Run the first command **before** editing. Save your changes, then run the second command against the same target.

```sh
arbiter baseline src -o before.json
arbiter scan src --baseline before.json --fail-on high
```

Old warnings stay visible in the counts. Only new, unwaived findings at high or critical severity can fail this check. Moving the same flagged line down a few lines does not make it new. Renaming the file or editing the line can. [See the comparison rules and limits](docs/cli.md#baselines).

To get help from an assistant, generate a review brief.

```sh
arbiter scan src --baseline before.json --format markdown > review.md
```

Read it before sharing. It includes file and instance names. Try this prompt with an assistant that has access to your code.

> Read the flagged function and its callers. Explain what the player should experience, whether this warning applies, and the smallest change that preserves that behavior. Show me the diff and a Studio test. Leave the baseline and waivers alone.

Rerun `arbiter scan src --baseline before.json --fail-on high` after reviewing the edit. For team use, see [GitHub Actions, editor integration and exceptions](docs/cli.md).

## How fast is a small Git review?

In a historical [benchmark](benches/README.md#git-review-with-one-edited-script) with one edited script and 64 MiB of unchanged Luau, skipping unchanged source reads reduced the median review time from **148 ms to 20 ms**. Both versions returned identical JSON. Our [Linux recheck](ENGINEERING-JOURNAL.md#rechecking-history) measured 267.534 → 178.005 ms on the same synthetic Git scenario. Full place scans follow a different path.

## Limits

Arbiter uses static patterns and Luau parsing. Some rules report only the first match per script. A helper in another file can make a warning misleading. A changed-file scan can miss interactions with unchanged files. Run a full scan before publishing and test the game in Studio.

For contributors, the [developer guide](docs/cli.md#development) covers building, testing and the workspace layout.
