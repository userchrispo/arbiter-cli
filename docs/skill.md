# Ask your coding assistant about Roblox performance

The Arbiter skill gives your assistant a repeatable way to check saved Luau or compare playtests. It asks for at most three leads, the evidence for each and one way to test the next change. You can also give it a result from Studio and skip installing the CLI.

> Use Arbiter. Did opening the shop get smoother in after.json than in before.json? Tell me about the longest pause, even if FPS went up. Leave the game unchanged.

## Add it to one project

Open a terminal in the root of **your game project**, in a checkout you trust. Run `arbiter skill show` to read the instructions first. Choose the command for your app. Installing touches only its project skill folder and any required parent directories.

| App | Command | Folder created |
| --- | --- | --- |
| Codex | `arbiter skill install codex` | `.agents/skills/arbiter` |
| Claude Code | `arbiter skill install claude-code` | `.claude/skills/arbiter` |
| Cursor | `arbiter skill install cursor` | `.cursor/skills/arbiter` |
| Antigravity | `arbiter skill install antigravity` | `.agents/skills/arbiter` |

Codex and Antigravity share a folder. Install it once. If another app already sees that copy, skip a second install. Reopen the project, select the skill in the app and try the question above with your own files. In Codex type `$arbiter`. In Claude Code type `/arbiter`. For Claude Desktop use the [Studio connector](studio-setup.md).

**Missing command?** In a trusted checkout of the Arbiter revision containing this guide, run `cargo install --locked --path crates/arbiter-cli` with [Rust and Cargo](https://rustup.rs/). Return to the game folder before installing the skill. Check `arbiter --help` even if the version looks current.

**Manual install.** Copy the entire [arbiter folder](../skills/arbiter) into the matching project's skills directory. The final path must end in `skills/arbiter/SKILL.md`. Keep `agents/openai.yaml` beside it in its original subfolder. Some older Antigravity versions use `.agent/skills`. Check the app's discovery location if it cannot find the skill.

## Try a repeatable review

1. In a copy of your project, save a Luau change. Ask “Use Arbiter to review my uncommitted changes under src. Which finding should I check first?” This needs a Git repository with a commit. For a saved Studio place, ask it to check the exact file instead.
2. If it finds a possible slowdown, ask for the location, how often the work might run and a playtest that could disprove it. A source scan cannot measure game FPS.
3. [Record the same action](profile.md) on both versions. Use **Export data** to save the two captures. Ask the question at the top of this page. For function costs give it [Script Profiler exports](hotspots.md) separately.

## Privacy and removal

The two installed files contain instructions and display metadata. There is no API key, background process or model included. Your assistant still uses its own permissions, provider and billing. A hosted model may receive file names, prompts and tool results. Inspect what you share, use read-only permissions and keep credentials out of chat. Skill instructions alone cannot enforce app permissions.

The optional [Studio MCP connector](studio-mcp.md) transfers a question you choose to share. The skill works independently. For a chat with no skill support, choose **Ask AI** in Studio, review the question and paste it yourself.

Installing again checks for an exact byte match. Git line ending conversions also count as changes. A different, incomplete or linked folder stops installation. To update, review and move just the old `arbiter` folder outside the discovery directory first. To uninstall, remove only that folder and reopen the project. Keep unrelated skills and settings. Avoid running the installer while another process changes those directories.
