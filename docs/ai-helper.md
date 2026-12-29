# Get an explanation in Studio

You can record, compare and review code with AI turned off. To ask what a result means, try **Ask AI → Select question**, copy it and paste it into an AI app you trust. Only share text you have checked.

For answers inside the dashboard, use the optional desktop helper on the computer running Studio. It uses Python 3.10+ with Tk. No Python packages are needed. In the downloadable kit, substitute `AI` for `companion`.

1. Extract everything to a trusted folder outside your game. Open **companion** and double-click **Open Arbiter AI.cmd** on Windows or **Open Arbiter AI.command** on macOS. If you prefer a terminal, open one in the extracted folder and run `python3 -I companion/arbiter_ai.py`. On Windows use `py -3 -I companion/arbiter_ai.py`. If the window does not open, check `python3 -m tkinter` or `py -3 -m tkinter` and install the Tk component of Python.
2. Choose **Claude** for an Anthropic API key or **OpenAI** for an OpenAI API key. Check the model name against the provider account. API billing can be separate from chat subscriptions. For **Ollama**, start a trusted local installation on its default port and type the exact name of an installed model. No key is required for Ollama. Check that your installation uses a local model and has cloud access disabled if you need offline operation.
3. Enter any API key **only in the desktop helper**. Choose **Get a Studio code → Copy code**. Leave the helper running. In Studio's Arbiter panel, choose **Ask AI**, paste the private code beginning with `ARB-` and click **Connect**. Approve local plugin HTTP access only for `127.0.0.1:49123`. Leave the separate Studio bridge disconnected.
4. Review the question. **Send question** sends the displayed text with instructions for a short explanation. The answer is displayed as plain text. Treat it as a suggestion. Repeat the same action several times and check controls, animation and graphics yourself.
5. Click **Disconnect** in Studio and **End session** in the helper. Disconnecting in Studio stops future sends from the panel. It cannot cancel a request the provider has already received. To uninstall the helper, close it and delete the file.

If you already use Claude or Google Antigravity, the optional `studio_mcp.py` connector enables **Copy MCP setup** when placed beside the helper. Add that configuration to your app and ask it to call `arbiter_pair_studio`. Connect in Studio, click **Share question**, then ask the app to use `arbiter_read_question`. The answer appears there. This route uses your existing app and needs no provider key in the helper. See [connector setup](https://github.com/userchrispo/arbiter-cli/blob/1e96dbdf34463069308eb56cd3881648957e3353/docs/studio-mcp.md).

## What leaves my computer?

- The dashboard generates a short question from summary numbers or a fixed explanation of a possible change. It omits project paths, source and player identifiers. No AI request runs automatically. The helper trusts whoever holds the session code, so keep the code private and use a trusted computer. A local listener could impersonate the helper.
- Keys stay in the running helper and go to the selected provider over HTTPS. Arbiter does not write them to disk. Clipboard history, other software on your computer, provider logs and retention policies are outside Arbiter's control. OpenAI requests set `store=false`. No AI answer can issue game edits through this helper.
- One session lasts up to an hour with ten send attempts, including failed sends. Only one client or helper can hold the port. If pairing fails, close any other provider helper or call `arbiter_disconnect` in your MCP app. Restart for a fresh code. If pairing succeeds but a request fails, check model access, billing and connectivity. A slow answer can time out.
- The settings use [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create), [OpenAI Chat Completions](https://platform.openai.com/docs/api-reference/chat/create) and [Ollama's compatible endpoint](https://docs.ollama.com/api/openai-compatibility). Use a model that supports the request options.

## Verification

Run `python3 -B tests/test_advisor.py` and `python3 -B benches/bench_advisor.py`. They use fake provider responses with real local HTTP and require no credentials. The timing excludes Studio, GUI interaction, model execution and internet latency. Native Studio and live accounts still require testing.
