# Arbiter for Roblox

**Find where your game slows down, try one change and see whether the pause got shorter.** Arbiter is a Roblox Studio plugin and a command-line tool for reviewing Luau.

Say your shop opens instantly with ten items but freezes with 2,000. Use the plugin to time the freeze, look for repeated work and replay the same test after an edit. Use the code checks to catch risks a playtest can miss, like a shop accepting an unchecked purchase quantity.

[Start in Studio](#start-in-studio) · [Check saved code](#check-saved-code) · [Ask an assistant](#ask-about-a-playtest) · [Try the examples](#try-it-without-a-game)

![Arbiter in a wide Studio panel. The frame rate is on the left. Orange and blue bars compare pauses before and after a change.](docs/playtest-comparison.png)

*Dashboard preview with simulated readings. The numbers illustrate how to read a comparison. Your game needs its own measurements.*

## What can Arbiter tell me?

| What you notice | What to check | What you can decide |
| --- | --- | --- |
| “It says 60 FPS, but the shop still freezes.” | [Compare two playtests](docs/profile.md) and look at the tallest bars. | Did the longest pause shrink, or did only the average improve? |
| “The shop gets slower as I collect pets.” | [Review the five supported edits](GAME-OPTIMIZATION.md#try-the-studio-optimizer) for repeated list, text and object work. | Which piece of code is worth changing, and what must still behave the same? |
| “It started after yesterday’s update.” | [Compare Script Profiler exports](docs/hotspots.md) and [check the edited scripts](docs/optimize.md). | Which functions used more CPU time? Where should you look first? |
| “An assistant rewrote my trading system.” | [Review the saved files](docs/example.md) with 18 defensive checks. | What does the server need to verify before it moves items or saves data? |

## Start in Studio

**Just want to measure?** [Open the Studio recorder](studio-plugin/ArbiterPlugin.server.luau), choose **Download raw file** on GitHub and rename it **Arbiter.lua**. You can record and compare without a terminal, an AI account or a script in your game. Recording leaves gameplay, graphics and animations alone.

**Want suggested edits too?** The full plugin adds **Optimize** and **Game activity**. If you have **Arbiter.lua**, start at step 1.

<details>
<summary>Build the full plugin from source</summary>

[Download the source with the full builder](https://github.com/userchrispo/arbiter-cli/archive/e363c249ce10611e5b9fa0be236324755988fd02.zip), extract it and run this in the extracted project folder with Python 3.9 or newer. On Windows use `py -3` in place of `python3`.

```sh
python3 studio-plugin/build.py --full --output ../Arbiter.lua
```

The file appears one folder above the project. [Full setup and troubleshooting](https://github.com/userchrispo/arbiter-cli/blob/e363c249ce10611e5b9fa0be236324755988fd02/docs/profile.md).

</details>

1. **Install once.** In Studio, open **Plugins → Plugins Folder**. Save your work, close Studio and put one copy of **Arbiter.lua** in that folder. Reopen Studio and choose **Arbiter** on the Plugins toolbar. Leave **Studio bridge** disconnected.
2. **Record the problem.** Open a saved copy of your game. Press **Play**, let the scene load and choose **Record playtest**. Open the shop, scroll once and close it. When **Cancel** changes to **Stop and review**, finish the action and stop recording. Choose **Save as Before** while still playing.
3. **Try one edit.** Stop Play. Make a change yourself or choose **Optimize → Check scripts** in the full plugin. It checks enabled player scripts for five patterns. Review a suggestion before choosing **Apply this edit**. No match? [Look for the slow function](docs/hotspots.md).
4. **Replay the action.** Start Play and choose **Record again** or **Record playtest**. Repeat the same steps several times on the same device at the same graphics quality. Check item order, prices, buttons and animations.

If anything breaks, use **Restore previous code** while available, Studio Undo or your saved copy. Choose **Clear Before** before switching games.

### Read the result

- **FPS** means frames drawn per second. Higher usually looks smoother. Arbiter estimates it from client frame samples. If either recording lacks those samples, the comparison shows update times instead.
- **Tall bars** mean longer waits between game updates. Look for a spike when the menu opens. A higher FPS can still come with a worse freeze.
- **“95% took up to”** tells you how long most updates took. For example, 18 ms means at least 95 out of 100 updates arrived within 18 milliseconds. Check **Longest wait** for the pause that this number can hide.

**Comparing several runs?** Choose **Export data** and save the full recording before leaving each playtest. **Save as Before** keeps just one summary.

[Compare several runs in the CLI preview](https://github.com/userchrispo/arbiter-cli/blob/2076ebcf8a0f35919fdb391cba3e07c71429bcbd/docs/repeated-playtests.md). In the synthetic example, the first run improved from 18 to 12 ms. Across three runs the middle result actually went from 18 to 18.9 ms, and one pause lasted 95 ms. That’s a reason to investigate before keeping the edit.

### Can this raise FPS?

Yes, if the work you remove was holding up the next frame. A faster menu can also give you a shorter pause with the same average FPS.

A shop might put each new item at the front of a list, shifting every earlier item one place each time. [One supported edit](docs/tablework.md) builds a private list and reverses it once. The newest item still appears first. Test that every button still selects the right item.

| Work measured in standalone Luau | Before | After |
| --- | ---: | ---: |
| Build four newest-first lists of 4,096 cards | 13.19 ms | 0.43 ms |
| [Join 512 text rows](docs/textwork.md) eight times | 11.60 ms | 0.44 ms |

These are [synthetic tests of the loops](PERFORMANCE.md#five-optional-studio-edits). Small lists can get slower. We haven’t measured an FPS gain in a live game. [See how to test your own game](GAME-OPTIMIZATION.md).

<details>
<summary>See how Arbiter explains an edit before you apply it</summary>

![Simulated Studio review of a long label. The current code copies earlier rows every time. The proposed code joins the rows once.](docs/playtest-edit.png)

Check the longest label in your game. Make sure each row still appears once, in order, with the same spacing. Skip the change for short labels.

</details>

## Ask about a playtest

Choose **Ask AI → Select question**, read the text and copy it into a chat you trust.

> The shop looks smoother while scrolling, but it still freezes when it opens. What changed, what can’t these numbers tell me, and what should I test next? Leave my game unchanged.

| Where you want help | How to use it |
| --- | --- |
| In Codex, Claude Code, Cursor or Antigravity | [Install the Arbiter skill preview](https://github.com/userchrispo/arbiter-cli/blob/885c444eb4d3da63421980ed59be46563e0057a5/docs/skill.md). It guides the assistant through saved changes and playtest comparisons. It works with pasted results too. |
| In Claude Desktop or Antigravity | [Connect the app](docs/studio-setup.md) to receive just the question you choose to share from Studio. [Manual setup and Claude Code](docs/studio-mcp.md). |
| Inside Studio | [Open the desktop helper](docs/ai-helper.md) to use Claude, OpenAI or a local Ollama model. Put provider keys only in the helper. Only the temporary pairing code belongs in Studio. |

Recording and local checks work offline. AI is optional. Your app or provider can receive prompts, names and tool results and may charge for use. Review shared text and app permissions first. The plugin displays answers as text. You decide what to change.

## Check saved code

Install [Rust and Cargo](https://rustup.rs/) and Git. Run the following in a terminal. Check `arbiter --help` for available commands. The guides above link to specific revisions for newer features.

```sh
cargo install --locked --git https://github.com/userchrispo/arbiter-cli arbiter-cli
arbiter --help
```

| What you have | Run |
| --- | --- |
| A saved place or model | `arbiter scan "My Game.rbxl"` or `arbiter scan Tree.rbxm` |
| A Rojo project | `arbiter scan src --require-scripts` |
| Uncommitted edits in Git | `arbiter scan src --diff HEAD --format markdown` |
| A script that does too much every frame | `arbiter optimize src --limit 3` |
| A finding you want explained | `arbiter explain ARB-007` |

Save first. A folder scan skips nested place and model files. Pass those files directly. A Git review checks entire changed files, so older problems can appear. A clean result cannot prove that a game is correct. Run a full check and test in Studio before publishing.

### Did this edit introduce a warning?

Run the first command **before editing**. Save the edit, then run the second command.

```sh
arbiter baseline src -o before.json
arbiter scan src --baseline before.json --fail-on high
```

Only new, unwaived findings at high or critical severity can fail this check. [See how matches work](docs/cli.md#baselines). The [GitHub Actions example](docs/cli.md#github-actions) checks the entire target.

For an assistant, use the [compact review preview](https://github.com/userchrispo/arbiter-cli/blob/1bdf96b0dd1fab2a66c3db18d4cf7a5b898cb8ab/docs/brief.md) to share counts and example locations without source lines. Each group shows one example. A count of 64 means 63 other matches in that group.

<details>
<summary>How to try a preview if your CLI is missing a command</summary>

These features have separate review builds. Check `arbiter skill --help`, `arbiter profile --help` and `arbiter scan --help`. If the option you want is missing, review the matching source below and extract it. From that folder run `cargo build --locked --release --bin arbiter`. This keeps your current install intact.

| Preview | Download | Example arguments |
| --- | --- | --- |
| Project skill | [Source ZIP](https://github.com/userchrispo/arbiter-cli/archive/885c444eb4d3da63421980ed59be46563e0057a5.zip) | `skill show` |
| Repeated playtests | [Source ZIP](https://github.com/userchrispo/arbiter-cli/archive/2076ebcf8a0f35919fdb391cba3e07c71429bcbd.zip) | `profile first.json --repeat second.json` |
| Compact scan | [Source ZIP](https://github.com/userchrispo/arbiter-cli/archive/1bdf96b0dd1fab2a66c3db18d4cf7a5b898cb8ab.zip) | `scan src --format brief` |

Use the built executable, for example `./target/release/arbiter skill show` or `.\target\release\arbiter.exe skill show` on Windows. To install a skill, run that executable by its full path from your **game project** with `skill install codex`, `skill install claude-code`, `skill install cursor` or `skill install antigravity`.

</details>

## Try it without a game

From a checkout of this repository, run these commands on the included synthetic captures. You can [download the source](https://github.com/userchrispo/arbiter-cli/archive/refs/heads/main.zip) and extract it first.

```sh
arbiter profile examples/heartbeat-after.json --baseline examples/heartbeat-before.json
arbiter hotspots examples/cpu-after.json --baseline examples/cpu-before.json --growth
```

The first example reports a **50.3 ms wait** and a **1.83 ms increase** in the 95% update time. The second shows **updateSigns** at `Workspace.Track:31` using **5 more milliseconds of CPU per recorded second**. These are separate examples. The CPU export cannot explain the pause in the first file.

### Try it on one line

Save `Notice:InvokeClient(player, "Ready")` as `Notice.server.luau` in a scratch folder. Run `arbiter scan Notice.server.luau --fail-on high`. Expect **ARB-007** and exit code **1**. The sending task waits for the player’s client to reply. Does a “Ready” popup need that reply?

In the snippet, replacing `InvokeClient` with `FireClient` clears this warning. A real change also needs a RemoteEvent and a matching client listener. [Check Roblox’s event behavior](https://create.roblox.com/docs/scripting/events/remote) and test that the popup appears once and the round starts on time.

## Troubleshooting

| Problem | First thing to check |
| --- | --- |
| I can’t find Arbiter in Studio. | Check the Plugins Folder for one file named `Arbiter.lua`. Remove a hidden `.txt` extension if present, then restart Studio. |
| Optimize is missing. | The standalone recorder only measures playtests. Install the full plugin to review edits. |
| I see zero scripts. | Save the file, check the target and pass a place or model directly. Disabled scripts are skipped. |
| My command is missing. | Check `which arbiter` on macOS or Linux, or `Get-Command arbiter` in PowerShell. Two builds can have the same version but different commands. |

## Go deeper

[CLI and troubleshooting](docs/cli.md) · [Configuration](docs/configuration.md) · [Sample report](docs/example.md) · [Game optimization guide](GAME-OPTIMIZATION.md)

[Architecture](ARCHITECTURE.md) · [Measured results](10WH-LEADERBOARD.md) · [Performance limits](PERFORMANCE.md) · [Run the benchmarks](BENCHMARKS.md) · [Research](RESEARCH.md) · [Roadmap](ROADMAP.md) · [Engineering journal](ENGINEERING-JOURNAL.md)
