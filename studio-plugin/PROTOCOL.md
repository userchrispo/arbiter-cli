# Arbiter Studio plugin protocol

`ArbiterPlugin.server.luau` talks to a local Arbiter host (the desktop app, or
any tool that implements this document) over plain HTTP on the loopback
interface. This file is the contract between the two sides. The plugin is the
reference for the client side. The host is not part of this repository.

## Transport

- Base URL: `http://127.0.0.1:49122`. The plugin never contacts any other host.
- Authentication: every request carries `Authorization: Bearer <session token>`.
  The user copies the token from the host into the plugin widget and clicks
  **Pair**. The plugin stores it with `plugin:SetSetting("ArbiterSessionToken")`.
- The host must answer `401` to a missing or wrong token. The plugin shows
  `[AUTH]` and keeps polling. It shows `[CONNECTED]` again after the next
  answer that is not a 401.
- Bodies are JSON (`Content-Type: application/json`).
- The plugin only polls while Studio is in edit mode (`RunService:IsEdit()`),
  the widget is open and the user has clicked **Pair** in this Studio session,
  once every 1.5 s. A remembered token is filled into the box but starts no
  request until Pair. After Pair, polling resumes whenever the widget reopens,
  by the toolbar button or by Studio itself.
- A playtest runs its own copy of the plugin. That copy never polls. It only
  forwards harness result lines (see below) with the remembered token, and only
  for nonces that a paired edit session installed.

## Endpoints

| Method | Path | Direction | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/studio/next-command` | host → plugin | Next queued command, or an empty body / non-2xx when there is none |
| `POST` | `/api/studio/ack` | plugin → host | Result of a command |
| `POST` | `/api/studio/trace` | plugin → host | Phase-1 playtest trace (recorded, or emitted by the explorer harness) |
| `POST` | `/api/studio/redteam-result` | plugin → host | Results printed by an installed red-team harness |

## Commands (`GET /api/studio/next-command`)

The response body is one JSON object with an `id` (any JSON value, echoed
back in the ack) and an `action`. Unknown actions are ignored without an ack.
A known action whose required fields are missing or have the wrong type is
refused with an ack (`applied: false`, message starting `Malformed`), so the
host is not left waiting.

### `apply_patch`

```json
{
  "id": 42,
  "action": "apply_patch",
  "roblox_path": "ServerScriptService/Economy/ShopHandler",
  "patched_source": "<full new source>",
  "original_source": "<full source the patch was computed from>"
}
```

`patched_source` and `original_source` correspond to the fields of the same
name in each entry of `arbiter patch --json`, and the command's `roblox_path` is
that entry's `studio_path`. A host should forward `original_source` unchanged.
`roblox_path` and `patched_source` must be strings. `original_source` must be a
string, or absent or `null` (the unverified case below); any other value is
refused as malformed.

`roblox_path` is a `/`-separated DataModel path. `studio_path` equals the
entry's `roblox_path` when the scan read a place file or a Rojo project. A plain
folder or a single `.luau` file has no instance tree, so its `roblox_path` is a
file path; `studio_path` then maps it the way `rojo init`'s default project
syncs it (`src/server/Shop.server.luau` -> `ServerScriptService/Server/Shop`,
`src/client` -> `StarterPlayer/StarterPlayerScripts/Client`, `src/shared` ->
`ReplicatedStorage/Shared`), or from a folder named after a service. That
mapping is a best guess: if no script there has `original_source`, the plugin
refuses the patch rather than writing elsewhere. Entries written by older
versions have no `studio_path`. If a host sends a file path anyway (one ending
in `.lua` or `.luau` that matches no script), the plugin refuses it with a
`Not a DataModel path` message; apply such a patch on disk with
`arbiter patch --apply`.

- **With `original_source` (verified).** The plugin looks at every script at
  `roblox_path` and picks the one whose current editor source equals
  `original_source` (line endings normalised). If none matches, the script
  changed after the scan and the patch is refused. The source is checked again
  inside `ScriptEditorService:UpdateSourceAsync`, so an edit made while the
  command is applied cancels it. Same-named sibling scripts are never patched
  by mistake.
- **Without `original_source` (unverified).** Older hosts do not send the
  field. The plugin still applies the patch when exactly one script exists at
  `roblox_path`, and refuses ambiguous paths. Nothing protects against edits
  made since the scan, so the result is labelled *unverified* in the widget and
  in the ack. Hosts should always send `original_source`.

Every applied patch is one `ChangeHistoryService` recording, so Ctrl+Z undoes it.
If Studio cannot start a recording (another plugin's recording is open), the
patch is refused with a message containing `busy` rather than applied without
undo. The host may resend it.

### `run_redteam_harness`, `run_explorer_harness`, `run_collusion_harness`

```json
{ "id": 7, "action": "run_redteam_harness", "harness_luau": "<source>" }
```

The plugin installs `harness_luau` as:

| Action | Instance |
| --- | --- |
| `run_redteam_harness` | `StarterPlayer.StarterPlayerScripts.ArbiterRedTeamHarness` (LocalScript) |
| `run_explorer_harness` | `StarterPlayer.StarterPlayerScripts.ArbiterExplorerHarness` (LocalScript) |
| `run_collusion_harness` | `ServerScriptService.ArbiterCollusionHarness` (Script) |

Each install replaces every `__ARBITER_NONCE__` in the source with a fresh
nonce. The plugin keeps the newest nonce of each of the three harnesses in its
settings (`ArbiterHarnessNonces`), so the plugin copies that Studio starts for a
playtest know them. Reinstalling a harness retires its previous nonce. If the
source has no `__ARBITER_NONCE__`, the install still succeeds and the message
warns that the harness's results will not be forwarded. Harnesses are generated
by `arbiter redteam`.

## Acks (`POST /api/studio/ack`)

```json
{ "id": 42, "applied": true, "verified": true, "message": "Patched ServerScriptService/Economy/ShopHandler (Ctrl+Z undoable)" }
```

- `applied`: whether the command took effect.
- `verified`: present for `apply_patch`, including refusals. `true` only when
  the patch was applied and matched against `original_source`.
- `message`: human-readable detail, also shown in the widget.

## Harness output

Installed harnesses print single log lines that the plugin forwards:

- `[Arbiter RedTeam:<nonce>] RESULTS_JSON=<json>` is posted to `/api/studio/redteam-result`.
- `[Arbiter RedTeam:<nonce>] TRACE_JSON=<json>` is posted to `/api/studio/trace`.

A line is forwarded only when:

- it starts with the `[Arbiter RedTeam:<nonce>]` prefix (text before it is not
  allowed);
- `<nonce>` is the newest nonce of one of the three harnesses;
- it is the first line with that nonce that this copy of the plugin has
  delivered. Each harness prints its result once per run, so a script that
  saw the line cannot replay it with other results. Each playtest starts new
  plugin copies, so every run is forwarded. If the POST fails, the nonce is not
  used up.

Plugins older than per-install nonces used one shared nonce
(`ArbiterRedTeamNonce`). The plugin still accepts it until all three harnesses
have been reinstalled.

## Trace schema (`POST /api/studio/trace`)

The format matches `TraceSession` in `crates/arbiter-fuzzer/src/redteam.rs`
(`schema_version` `"1.0"`):

```json
{
  "schema_version": "1.0",
  "session_id": "trace-1765400000",
  "place_name": "PetPlaza",
  "place_id": 0,
  "recorded_at": "2026-12-11T10:00:00Z",
  "duration_sec": 42.5,
  "initial_economy": { "Coins": 100 },
  "final_economy": { "Coins": 40 },
  "events": [
    {
      "seq": 1,
      "timestamp_ms": 1520,
      "kind": "remote_event",
      "target_path": "ReplicatedStorage.Remotes.BuyItem",
      "remote_name": "BuyItem",
      "args": ["sword", 1],
      "arg_types": ["string", "number"],
      "economy_before": { "Coins": 100 },
      "economy_after": { "Coins": 40 }
    }
  ]
}
```

`kind` is one of `remote_event`, `remote_function`, `proximity_prompt`,
`click_detector` or `economy_delta`. Arguments that are not strings, numbers or
booleans are sent as `tostring(value)`. A recording holds at most 250 events.
