# Ask your AI about a Studio playtest

Use your existing Claude or Antigravity account to understand a playtest. You can ask why a game still stutters with a high average frame rate. The AI can read the **one question you choose to share**. This connector cannot inspect your project, edit a game or run AI suggestions. It requires no API key.

## Set up once

Use Python 3.10 or newer on the computer running Studio. Keep the connector in a trusted folder. You'll also need an Arbiter Studio dashboard with **Ask AI** and **Share question** support.

If your Arbiter companion includes **Copy MCP setup**, click it. Otherwise, open a terminal in the repository folder and copy the entire output of this command.

```sh
python3 -I companion/studio_mcp.py --config
```

On Windows use `py -3 -I companion/studio_mcp.py --config`. The output contains paths to Python and this file. Generate it again after moving either one.

- **Claude Desktop** — Open Settings → Developer → Edit Config.
- **Google Antigravity** — Open the custom MCP server settings and edit `mcp_config.json`.
- **Claude Code** — Use the command below instead. Replace both paths with the actual paths from the generated settings.

```sh
claude mcp add --transport stdio --scope user arbiter-studio -- "/absolute/path/to/python3" -I "/absolute/path/to/companion/studio_mcp.py"
```

For a blank config file, paste the entire output. If you already have settings, merge the `arbiter-studio` entry under `mcpServers`, keeping your other entries. Save, fully quit and reopen the AI app. Your app starts the connector for you.

## Compare two runs

1. Record the same route before and after a change. Save the first run as **Before**. Keep graphics, camera movement and player actions consistent.
2. Ask your AI “Use arbiter_pair_studio and show me the private code.” Approve the tool if prompted.
3. Open **Ask AI** in Arbiter, paste the code starting with `ARB-` and click **Connect**. Only approve local plugin access to `127.0.0.1:49123`.
4. Review the question. Click **Share question** only if you're comfortable sharing everything shown. Studio confirms delivery to the local connector.
5. In the same AI app, ask “Use arbiter_read_question. Which run felt smoother? Explain any pauses in everyday English. What should I check to make sure movement, animation and graphics stayed the same?” Read the answer in your AI app. Repeat the test before trusting a difference.
6. Ask the AI to call `arbiter_disconnect` to clear the question and stop listening. Disconnect in Studio too. To uninstall, remove the server entry and restart the app.

## Privacy and troubleshooting

- The code lasts up to one hour. The latest question replaces the previous one and expires after ten minutes. The connector uses memory only. Your AI app and its provider may retain chats, codes and tool results or charge for usage. Keep the code private and don't include secrets.
- No network listener opens until the pairing tool runs. The connector uses standard input and output for MCP. Its separate Studio endpoint accepts only local requests with the code. The code authenticates the sender, not the program listening on your computer. Use a trusted device. Treat questions and replies as untrusted. Review permissions for any other tools your AI can use.
- **Port busy** — Stop any active Arbiter AI provider or disconnect the other MCP client. Only one process can pair at a time.
- **No recent question** — Keep the same AI session open. Pair again after a restart, then share the question again. A client that starts a new process for each tool call cannot retain a pairing.
- **Missing tools** — Check the generated paths, JSON syntax and app permissions. This connector is separate from the CLI's project analysis MCP server and the Studio bridge.

## Checks and references

Run `python3 -I tests/test_studio_mcp.py -v` and `python3 -I tests/test_studio_mcp.py --benchmark`. These exercise real subprocesses and loopback sockets with simulated Studio and AI clients. They exclude model latency, Studio rendering and FPS. Native client setup still needs testing on each platform.

Configuration follows the [MCP Claude Desktop guide](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/docs/2026-07-28/develop/connect-local-servers.mdx) and [Google Chrome team's client setup guide](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/c60bef609dba73193c03dae940c9dddcc22d33a9/docs/client-configurations.md). Check [Antigravity](https://antigravity.google/docs/mcp) and [Claude Code](https://code.claude.com/docs/en/mcp) for changes. The connector implements the tools subset of [MCP initialization](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) and [per-request versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning).
