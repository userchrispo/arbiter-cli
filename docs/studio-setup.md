# Connect your AI app without editing JSON

Use this option with the Arbiter AI helper and the Studio connector on the computer where you run Roblox Studio. Keep `studio_setup.py`, `studio_mcp.py` and `arbiter_ai.py` together in a private folder you trust. You need Python 3.10 or newer with Tk. This route uses your existing AI account.

## Add Arbiter once

1. Find your app's settings file. For **Claude Desktop**, open **Settings → Developer → Edit Config** and locate `claude_desktop_config.json`. For **Google Antigravity**, open the custom MCP server settings and locate `mcp_config.json`. MCP lets your app use local tools.
2. Save your work and quit the app. Close any editor that has the file open. The file and its backup may contain secrets. Use a private folder on your computer.
3. Open **Arbiter AI**. Choose **In Claude or Antigravity → Choose settings file**. Select the existing file you found in step 1.
4. Check the app, settings path, Python program and connector path in the preview. Confirm only if you recognize them. Arbiter saves a backup beside the file and adds one entry called `arbiter-studio`. Running setup again with the same paths leaves the file unchanged.
5. Reopen your AI app. In Arbiter AI, choose **Copy pairing request**. Paste the request in a chat. Approve the pairing tool if prompted. In Studio, open **Ask AI**, paste the private code beginning with `ARB-`, then choose **Connect**.
6. Read the question in Studio. Choose **Share question** only if you want your AI to receive that text. In Arbiter AI, choose **Copy request for advice**. Paste the request in the same chat to get your answer. Your provider may charge for use or retain shared text.
7. To end the session, ask your app to use `arbiter_disconnect`. Choose **Disconnect** in Studio.

## If setup stops

The picker needs an existing, writable, local file with one of the two names above. It accepts a blank file or a UTF-8 JSON object up to 1 MiB. Check for comments, duplicate keys, a conflicting Arbiter entry, file links or a folder reached through a link. If you moved the helper, remove its old entry through the app first. **Copy MCP setup** remains available for manual configuration.

Arbiter checks for edits before replacing the settings file. A change in the short interval between the last check and replacement can still be lost. Keep the app closed during setup. The replacement and backup use owner-only permissions on POSIX systems. Windows inherits folder permissions. File-specific permissions and other metadata may change.

## Restore your settings

Quit your AI app. If you have made other changes since setup, keep those changes and remove only `arbiter-studio` from `mcpServers` in the app's settings. Otherwise, move the current settings file aside and rename the backup shown at setup to the original filename. Reopen your app. Keep backups private. An interrupted or failed update can leave a uniquely named `.bak` or `.tmp` file. Verify the contents before restoring a backup. Never restore a temporary file.

For manual setup, see the [Claude Desktop guide](https://modelcontextprotocol.io/docs/develop/connect-local-servers) or [Antigravity documentation](https://antigravity.google/docs/mcp).
