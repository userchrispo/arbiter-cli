# Checking the plugin in real Studio

CI type-checks the plugin against Roblox's API definitions and runs it against a
mock of Studio (`tests/`). Neither one is Roblox. Run this checklist after a change
to the plugin, and before a release. It takes about 15 minutes. Write down any
step that doesn't give the expected result, along with what the widget showed.

The desktop app that normally drives the plugin is not in this repository, so
`tools/dev-host.py` stands in for it. It needs only Python 3 and listens on
`127.0.0.1:49122` and nowhere else.

## 1. Set up

1. Build the CLI with `cargo build --release`. Make a small test place or Rojo
   project with one vulnerable server script, for example the demo from
   `arbiter init-demo demo.rbxl`.
2. Generate commands for the host:
   ```bash
   arbiter patch demo.rbxl --json > patches.json
   arbiter redteam demo.rbxl --harness-out redteam.luau --explorer-out explorer.luau
   ```
3. Start the host and keep its terminal open:
   ```bash
   python3 studio-plugin/tools/dev-host.py --patches patches.json \
       --harness explorer=explorer.luau --harness redteam=redteam.luau --out-dir host-out
   ```
   It prints a token. Commands wait in its queue until the plugin asks for them.
4. Copy `studio-plugin/ArbiterPlugin.server.luau` into Studio's local plugins
   folder (Plugins tab → Plugins Folder). If Studio doesn't list it, rename the copy
   to `ArbiterPlugin.server.lua`. Restart Studio and open the test place.

## 2. Pairing and connection

| # | Do this | Expect |
| --- | --- | --- |
| 2.1 | Open the Arbiter widget before pairing | `Paste your Arbiter session token & click Pair.` The toolbar button shows as active while the widget is open. |
| 2.2 | Paste a wrong token and press Pair | `[AUTH] Invalid session token …`, and the host prints a `401` line. |
| 2.3 | Paste the host's token and press Pair | `[PAIRED] Connecting …`, then the queued commands start to arrive. The first request may make Studio ask whether the plugin can reach `127.0.0.1`: allow it. |
| 2.4 | Stop the host with `quit`, wait a few seconds, then start it again with `--token <the same token>` | `[OFFLINE] Start Arbiter app …` while it's down, then `[CONNECTED] Listening …` with no new pairing. |
| 2.5 | Close the widget, then open it again | Polling stops while the widget is closed (the host prints nothing) and starts again when it's open. |
| 2.6 | Restart Studio | The token is remembered, and the plugin connects without pressing Pair. |

## 3. Patches

Restart the host so that the patches are queued first.

| # | Do this | Expect |
| --- | --- | --- |
| 3.1 | Let the first `apply_patch` arrive | The widget shows `[OK] Patched <path> (Ctrl+Z undoable)`. The host prints `applied=True, verified=True`, and the script's source in Studio is the patched source. |
| 3.2 | Press Ctrl+Z once | The whole patch is undone in one step. |
| 3.3 | Edit the script by hand, then type `requeue` in the host | The patch is refused with `Script changed since the scan: …` and `applied=False, verified=False`. The script stays as you left it. |
| 3.4 | Undo your edit, start a drag or another undoable change in Studio, and `requeue` while it's in progress | It's refused with `Studio is busy with another undoable change …`, and nothing changes. If you can't make this happen by hand, skip it and note that. |
| 3.5 | Duplicate the script so that two siblings share its name, add a comment line to the copy, and `requeue` | The patch lands on the unedited original, and the copy is untouched. |
| 3.6 | Undo that patch, keep both siblings, and restart the host with `--unverified --token <the same token>` | The patch is refused with `Ambiguous path: 2 scripts at …`, because without `original_source` the plugin can't tell them apart. Delete the copy and `requeue`: it then lands with `[OK, UNVERIFIED] … host sent no original_source …`, and the host prints `verified=False`. |
| 3.7 | Scan a Rojo project or a plain folder, pass its `patches.json` to the host, and open the synced place | The patch lands on the script at its `studio_path`, not a file path. For a plain folder, the path is a best guess from the folder layout. If it guesses wrong, the plugin refuses the patch with `Script not found in DataModel: …` rather than writing anywhere else. |
| 3.8 | Press Play, then `requeue` in the host | Nothing arrives while the game is running. The queued commands are delivered once you stop. |

## 4. Harnesses and harness output

These steps answer the one question that the mock can't answer: whether the
plugin sees what harnesses print during a playtest.

| # | Do this | Expect |
| --- | --- | --- |
| 4.1 | Let the explorer and red-team harness commands arrive | Each one shows `Installed …`, and the harnesses appear in `StarterPlayer.StarterPlayerScripts`. Look at a harness's source: every `__ARBITER_NONCE__` has been replaced by a GUID. |
| 4.2 | Press Play (Play Solo) and let the harnesses run | The host prints `trace with N events` and `redteam-result: … bytes`, and saves them under `host-out/`. If nothing arrives, that's the answer to the question above: note it. |
| 4.3 | Run `arbiter redteam demo.rbxl --trace host-out/<the trace file>.json` | The trace loads, and the report uses it. |
| 4.4 | During Play, run `print("[Arbiter RedTeam:00000000-0000-0000-0000-000000000000] RESULTS_JSON={}")` in the command bar | Nothing is forwarded, because the nonce is wrong. |

## 5. Trace recorder

| # | Do this | Expect |
| --- | --- | --- |
| 5.1 | Press Record Phase-1 Playtest Trace, play for a short while and fire a few remotes, then press Stop | `[OK] Uploaded N trace events to Arbiter!` The host saves a trace. |
| 5.2 | Do the same with the host stopped | `[ERR] Failed to upload trace …`, and Studio keeps working. |

## 6. Unloading

| # | Do this | Expect |
| --- | --- | --- |
| 6.1 | Disable the plugin in Manage Plugins, or remove the file and restart | The host stops getting requests, and there are no errors in Output. |

## Reporting

Note the Studio version (Help → About), the commit you tested, and each step
that gave an unexpected result. Name the step by its number and paste the
widget's text. Logs from the host and the files in `host-out/` help too.
