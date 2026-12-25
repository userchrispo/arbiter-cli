# Arbiter

**Check the Luau in your Roblox game after every AI edit.** Arbiter runs 18 local checks on a saved Studio place, a model, a source folder or a single script. It points to the script and line, explains what could go wrong, and gives you a way to test the change.

Say an assistant adds a “Ready” popup. In a quick playtest, the popup appears. But does the server need to wait for the client to reply before starting the round?

```text
[High · ARB-007 · static check] Notice.server.luau:1
  Does the server need a reply?
  InvokeClient waits for the client code to return. A notification can stall the server task that sent it.
```

[See a sample report](docs/example.md) · [Try the before-and-after example](#try-it-on-one-line) · [CLI reference](docs/cli.md) · [GitHub Actions](docs/cli.md#github-actions) · [Benchmarks](benches/README.md)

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

Install [Rust and Cargo](https://rustup.rs/) and Git. The project is tested with Rust 1.92.0. Run these commands in a terminal.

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

In a [reproducible benchmark](benches/README.md#git-review-with-one-edited-script) with one edited script and 64 MiB of unchanged Luau, skipping unchanged source reads reduced the median review time from **148 ms to 20 ms**. Both versions returned identical JSON. This measures a synthetic Git change. Full place scans follow a different path.

## Limits

Arbiter uses static patterns and Luau parsing. Some rules report only the first match per script. A helper in another file can make a warning misleading. A changed-file scan can miss interactions with unchanged files. Run a full scan before publishing and test the game in Studio.

For contributors, the [developer guide](docs/cli.md#development) covers building, testing and the workspace layout.
