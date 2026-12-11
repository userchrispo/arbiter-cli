--!strict
-- Arbiter Open-Source Roblox Studio Plugin (auditable, zero external internet access)
-- Strictly loopback 127.0.0.1:49122 with per-session Bearer token.
-- Features: Lossless patch bridge + Phase-1 Playtest Trace Recorder + Phase-2 Red-Team Harness runner.

local ChangeHistoryService = game:GetService("ChangeHistoryService")
local HttpService = game:GetService("HttpService")
local LogService = game:GetService("LogService")
local Players = game:GetService("Players")
local ProximityPromptService = game:GetService("ProximityPromptService")
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local RunService = game:GetService("RunService")
local ScriptEditorService = game:GetService("ScriptEditorService")
local ServerScriptService = game:GetService("ServerScriptService")
local StarterPlayer = game:GetService("StarterPlayer")

local LOOPBACK_BASE = "http://127.0.0.1:49122"
local POLL_INTERVAL_SEC = 1.5
local MAX_TRACE_EVENTS = 250

-- Headers for a loopback request. Typed explicitly because Roblox's HTTP options
-- take `{ [string]: string | Secret }`, which an inline table literal of strings
-- does not match.
local function loopbackHeaders(sessionToken: string, withJsonBody: boolean): { [string]: string | Secret }
	local headers: { [string]: string | Secret } = { Authorization = "Bearer " .. sessionToken }
	if withJsonBody then
		headers["Content-Type"] = "application/json"
	end
	return headers
end

local toolbar = plugin:CreateToolbar("Arbiter")
local scanBtn = toolbar:CreateButton(
	"Arbiter",
	"Open Arbiter local security workbench, Trace Recorder & Studio patch bridge",
	"rbxassetid://4458901886"
)

local widgetInfo = DockWidgetPluginGuiInfo.new(
	Enum.InitialDockState.Right,
	false,
	false,
	360,
	480,
	280,
	320
)
local widget = plugin:CreateDockWidgetPluginGuiAsync("ArbiterWorkbench", widgetInfo)
widget.Title = "Arbiter Local Workbench"

local statusLabel = Instance.new("TextLabel")
statusLabel.Size = UDim2.new(1, -24, 0, 72)
statusLabel.Position = UDim2.new(0, 12, 0, 12)
statusLabel.BackgroundColor3 = Color3.fromRGB(24, 24, 27)
statusLabel.TextColor3 = Color3.fromRGB(244, 244, 245)
statusLabel.TextWrapped = true
statusLabel.TextXAlignment = Enum.TextXAlignment.Left
statusLabel.Font = Enum.Font.Code
statusLabel.TextSize = 13
statusLabel.Text = " Arbiter idle (loopback 127.0.0.1:49122)"
statusLabel.Parent = widget

local tokenBox = Instance.new("TextBox")
tokenBox.Size = UDim2.new(1, -112, 0, 32)
tokenBox.Position = UDim2.new(0, 12, 0, 96)
tokenBox.BackgroundColor3 = Color3.fromRGB(39, 39, 42)
tokenBox.TextColor3 = Color3.fromRGB(244, 244, 245)
tokenBox.PlaceholderText = "Paste Arbiter session token..."
tokenBox.ClearTextOnFocus = false
tokenBox.Font = Enum.Font.Code
tokenBox.TextSize = 12
tokenBox.Text = tostring(plugin:GetSetting("ArbiterSessionToken") or "")
tokenBox.Parent = widget

local saveBtn = Instance.new("TextButton")
saveBtn.Size = UDim2.new(0, 80, 0, 32)
saveBtn.Position = UDim2.new(1, -92, 0, 96)
saveBtn.BackgroundColor3 = Color3.fromRGB(16, 185, 129)
saveBtn.TextColor3 = Color3.fromRGB(9, 9, 11)
saveBtn.Font = Enum.Font.SourceSansBold
saveBtn.TextSize = 13
saveBtn.Text = "Pair"
saveBtn.Parent = widget

local traceBtn = Instance.new("TextButton")
traceBtn.Size = UDim2.new(1, -24, 0, 34)
traceBtn.Position = UDim2.new(0, 12, 0, 140)
traceBtn.BackgroundColor3 = Color3.fromRGB(59, 130, 246)
traceBtn.TextColor3 = Color3.fromRGB(255, 255, 255)
traceBtn.Font = Enum.Font.SourceSansBold
traceBtn.TextSize = 13
traceBtn.Text = "Record Phase-1 Playtest Trace"
traceBtn.Parent = widget

local HARNESS_NONCE_SETTING = "ArbiterHarnessNonces"
-- Plugin versions before per-install nonces stored one shared nonce here.
local LEGACY_NONCE_SETTING = "ArbiterRedTeamNonce"
local HARNESS_SLOTS = { "redteam", "explorer", "collusion" }

-- One nonce per harness slot, replaced on every install of that slot. Stored in
-- plugin settings so the plugin copies that Studio starts for Play Solo or a
-- Local Server read the nonces of the harnesses installed in edit mode.
local function loadHarnessNonces(): { [string]: string }
	local nonces: { [string]: string } = {}
	local stored = plugin:GetSetting(HARNESS_NONCE_SETTING)
	if type(stored) == "table" then
		for slot, nonce in pairs(stored) do
			if type(slot) == "string" and type(nonce) == "string" and nonce ~= "" then
				nonces[slot] = nonce
			end
		end
	end
	return nonces
end

local function loadLegacyNonce(): string?
	local legacy = plugin:GetSetting(LEGACY_NONCE_SETTING)
	if type(legacy) == "string" and legacy ~= "" then
		return legacy
	end
	return nil
end

local activeToken: string = tokenBox.Text
local harnessNonces = loadHarnessNonces()
-- Harnesses installed by an older plugin all carry this one nonce. It is accepted
-- until every slot has been reinstalled with a fresh nonce.
local legacyNonce = loadLegacyNonce()
-- Each harness prints its result line once per run. Forwarding only the first
-- line per nonce stops another script that saw that line from replaying it with
-- made-up results.
local forwardedNonces: { [string]: boolean } = {}
local linkState = "unknown"
local polling = false
local recordingTrace = false
local traceStartClock = 0
local traceInitialEconomy: { [string]: number } = {}
local traceEvents: { any } = {}
local traceConns: { RBXScriptConnection } = {}

-- Roblox allows sibling instances with the same name, so a path can resolve to
-- several scripts. Return every match and let the caller disambiguate.
local function findScriptsByPath(robloxPath: string): { LuaSourceContainer }
	local frontier: { Instance } = { game }
	for segment in string.gmatch(robloxPath, "[^/]+") do
		local nextFrontier: { Instance } = {}
		for _, inst in ipairs(frontier) do
			for _, child in ipairs(inst:GetChildren()) do
				if child.Name == segment then
					table.insert(nextFrontier, child)
				end
			end
		end
		if #nextFrontier == 0 then
			return {}
		end
		frontier = nextFrontier
	end
	local matches: { LuaSourceContainer } = {}
	for _, inst in ipairs(frontier) do
		if inst:IsA("LuaSourceContainer") then
			table.insert(matches, inst :: LuaSourceContainer)
		end
	end
	return matches
end

local function normalizeNewlines(source: string): string
	return (string.gsub(source, "\r\n", "\n"))
end

local function snapshotEconomy(): { [string]: number }
	local snap: { [string]: number } = {}
	local player = Players.LocalPlayer or Players:GetPlayers()[1]
	if not player then
		return snap
	end
	local ls = player:FindFirstChild("leaderstats")
	if ls then
		for _, child in ipairs(ls:GetChildren()) do
			if child:IsA("NumberValue") or child:IsA("IntValue") then
				snap[child.Name] = child.Value
			end
		end
	end
	return snap
end

local function serializeArgs(args: { any }): ({ any }, { string })
	local outVals: { any } = {}
	local outTypes: { string } = {}
	for i, v in ipairs(args) do
		local t = typeof(v)
		outTypes[i] = t
		if t == "string" or t == "number" or t == "boolean" then
			outVals[i] = v
		else
			outVals[i] = tostring(v)
		end
	end
	return outVals, outTypes
end

local function pushTraceEvent(kind: string, targetPath: string, remoteName: string, rawArgs: { any })
	if not recordingTrace or #traceEvents >= MAX_TRACE_EVENTS then
		return
	end
	local beforeSnap = snapshotEconomy()
	local vals, types = serializeArgs(rawArgs)
	local seq = #traceEvents + 1
	local tsMs = math.floor((os.clock() - traceStartClock) * 1000)
	local entry = {
		seq = seq,
		timestamp_ms = tsMs,
		kind = kind,
		target_path = targetPath,
		remote_name = remoteName,
		args = vals,
		arg_types = types,
		economy_before = beforeSnap,
		economy_after = beforeSnap,
	}
	table.insert(traceEvents, entry)
	traceBtn.Text = "Stop Trace (" .. tostring(#traceEvents) .. " events)"
	task.delay(0.1, function()
		entry.economy_after = snapshotEconomy()
	end)
end

local function trackConnection(conn: RBXScriptConnection)
	table.insert(traceConns, conn)
end

local function clearTraceConns()
	for _, c in ipairs(traceConns) do
		c:Disconnect()
	end
	table.clear(traceConns)
end

local function startTraceRecording()
	clearTraceConns()
	table.clear(traceEvents)
	recordingTrace = true
	traceStartClock = os.clock()
	traceInitialEconomy = snapshotEconomy()
	traceBtn.BackgroundColor3 = Color3.fromRGB(239, 68, 68)
	traceBtn.Text = "Stop Trace (0 events)"
	statusLabel.Text = " [REC] Recording Phase-1 Playtest trace..."

	-- Hook ProximityPrompts
	trackConnection(ProximityPromptService.PromptTriggered:Connect(function(prompt: ProximityPrompt, _player: Player)
		pushTraceEvent("proximity_prompt", prompt:GetFullName(), prompt.Name, { prompt.ActionText })
	end))

	-- Hook server-side RemoteEvents & ClickDetectors during Studio Play Solo
	if RunService:IsServer() then
		for _, desc in ipairs(ReplicatedStorage:GetDescendants()) do
			if desc:IsA("RemoteEvent") then
				trackConnection(desc.OnServerEvent:Connect(function(_player: Player, ...: any)
					pushTraceEvent("remote_event", desc:GetFullName(), desc.Name, { ... })
				end))
			end
		end
	end

	for _, desc in ipairs(workspace:GetDescendants()) do
		if desc:IsA("ClickDetector") then
			trackConnection(desc.MouseClick:Connect(function(_player: Player)
				pushTraceEvent("click_detector", desc:GetFullName(), desc.Name, {})
			end))
		end
	end
end

local function stopAndUploadTrace()
	recordingTrace = false
	clearTraceConns()
	traceBtn.BackgroundColor3 = Color3.fromRGB(59, 130, 246)
	traceBtn.Text = "Record Phase-1 Playtest Trace"

	local payload = {
		schema_version = "1.0",
		session_id = "trace-" .. tostring(os.time()),
		place_name = game.Name,
		place_id = game.PlaceId,
		recorded_at = os.date("!%Y-%m-%dT%H:%M:%SZ"),
		duration_sec = math.max(0.1, os.clock() - traceStartClock),
		initial_economy = traceInitialEconomy,
		final_economy = snapshotEconomy(),
		events = traceEvents,
	}

	if activeToken == "" then
		statusLabel.Text = " [WARN] Captured " .. tostring(#traceEvents) .. " events; pair token to upload."
		return
	end

	local ok, resp = pcall(function()
		return HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. "/api/studio/trace",
			Method = "POST",
			Headers = loopbackHeaders(activeToken, true),
			Body = HttpService:JSONEncode(payload),
		})
	end)
	if ok and resp.Success then
		statusLabel.Text = " [OK] Uploaded " .. tostring(#traceEvents) .. " trace events to Arbiter!"
	elseif ok and resp.StatusCode == 401 then
		statusLabel.Text = " [AUTH] Trace not uploaded: invalid session token. Paste token & click Pair, then record again."
	elseif ok then
		statusLabel.Text = " [ERR] Arbiter rejected the trace (HTTP " .. tostring(resp.StatusCode) .. ")"
	else
		statusLabel.Text = " [ERR] Failed to upload trace to 127.0.0.1:49122"
	end
end

-- Rojo and single-file scans report the file's path on disk (for example
-- `src/server/Shop.server.luau`), which is not a place in the DataModel.
local function looksLikeFilePath(robloxPath: string): boolean
	return string.find(robloxPath, "%.luau?$") ~= nil
end

--- Applies a full_moon-verified patch inside Studio wrapped in ChangeHistoryService
--- so Ctrl+Z cleanly reverts the edit. When the command carries the source Arbiter
--- scanned (`expectedSource`), the patch only lands on a script whose current source
--- still matches it: never on an edited script or a same-named sibling. Without it
--- the patch is "unverified": see studio-plugin/PROTOCOL.md.
local function applyVerifiedPatch(robloxPath: string, patchedSource: string, expectedSource: string?): (boolean, string)
	local candidates = findScriptsByPath(robloxPath)
	if #candidates == 0 then
		if looksLikeFilePath(robloxPath) then
			return false,
				"Not a DataModel path: "
					.. robloxPath
					.. " is a file from a Rojo or file scan. Apply it on disk with `arbiter patch --apply` and let Rojo sync it."
		end
		return false, "Script not found in DataModel: " .. robloxPath
	end

	local expected = if expectedSource then normalizeNewlines(expectedSource) else nil
	local target: LuaSourceContainer? = nil
	if expected then
		for _, candidate in ipairs(candidates) do
			if normalizeNewlines(ScriptEditorService:GetEditorSource(candidate)) == expected then
				target = candidate
				break
			end
		end
		if not target then
			return false, "Script changed since the scan: " .. robloxPath .. " (re-scan before patching)"
		end
	elseif #candidates > 1 then
		return false,
			"Ambiguous path: " .. tostring(#candidates) .. " scripts at " .. robloxPath .. " (re-scan with a newer Arbiter)"
	else
		target = candidates[1]
	end
	local targetScript = target :: LuaSourceContainer

	-- Without a recording the edit could not be undone with Ctrl+Z, so refuse
	-- rather than apply it. TryBeginRecording returns nil while another plugin's
	-- recording is open or a playtest is running.
	local recording = ChangeHistoryService:TryBeginRecording("ArbiterPatch", "Arbiter lossless security patch")
	if not recording then
		return false, "Studio is busy with another undoable change; patch not applied to " .. robloxPath .. " (retry)"
	end

	local stale = false
	local ok, err = pcall(function()
		ScriptEditorService:UpdateSourceAsync(targetScript, function(oldSource: string): string?
			-- Re-check inside the update so an edit racing this command is never clobbered.
			if expected and normalizeNewlines(oldSource) ~= expected then
				stale = true
				return nil
			end
			return patchedSource
		end)
	end)
	local applied = ok and not stale

	ChangeHistoryService:FinishRecording(
		recording,
		if applied then Enum.FinishRecordingOperation.Commit else Enum.FinishRecordingOperation.Cancel
	)

	if applied then
		if expected then
			return true, "Patched " .. robloxPath .. " (Ctrl+Z undoable)"
		end
		return true,
			"Patched "
				.. robloxPath
				.. " UNVERIFIED: host sent no original_source, so edits since the scan were not checked (Ctrl+Z undoable)"
	elseif stale then
		return false, "Script changed while patching: " .. robloxPath .. " (re-scan before patching)"
	end
	return false, tostring(err)
end

type HarnessSpec = {
	slot: string,
	tag: string,
	scriptName: string,
	className: string,
	label: string,
	parent: () -> Instance?,
	parentName: string,
}

local function starterPlayerScripts(): Instance?
	return StarterPlayer:FindFirstChild("StarterPlayerScripts")
end

local HARNESSES: { [string]: HarnessSpec } = {
	run_redteam_harness = {
		slot = "redteam",
		tag = "REDTEAM",
		scriptName = "ArbiterRedTeamHarness",
		className = "LocalScript",
		label = "Install Arbiter Red-Team harness",
		parent = starterPlayerScripts,
		parentName = "StarterPlayerScripts",
	},
	run_explorer_harness = {
		slot = "explorer",
		tag = "EXPLORE",
		scriptName = "ArbiterExplorerHarness",
		className = "LocalScript",
		label = "Install Arbiter Autonomous Explorer",
		parent = starterPlayerScripts,
		parentName = "StarterPlayerScripts",
	},
	run_collusion_harness = {
		slot = "collusion",
		tag = "COLLUSION",
		scriptName = "ArbiterCollusionHarness",
		className = "Script",
		label = "Install Arbiter 2-Client Collusion harness",
		parent = function(): Instance?
			return ServerScriptService
		end,
		parentName = "ServerScriptService",
	},
}

local function rememberHarnessNonce(slot: string, nonce: string)
	harnessNonces[slot] = nonce
	-- Once every slot has been reinstalled, no harness can still carry the old
	-- shared nonce, so stop accepting it.
	if legacyNonce then
		local allFresh = true
		for _, s in ipairs(HARNESS_SLOTS) do
			if not harnessNonces[s] then
				allFresh = false
			end
		end
		if allFresh then
			legacyNonce = nil
			plugin:SetSetting(LEGACY_NONCE_SETTING, nil)
		end
	end
	local stored: { [string]: string } = {}
	for _, s in ipairs(HARNESS_SLOTS) do
		local n = harnessNonces[s]
		if n then
			stored[s] = n
		end
	end
	plugin:SetSetting(HARNESS_NONCE_SETTING, stored)
end

local function installHarness(spec: HarnessSpec, harnessSource: string): (boolean, string)
	local parentInst = spec.parent()
	if not parentInst then
		return false, spec.parentName .. " not found"
	end
	-- A fresh nonce on every install: a harness left in an older copy of the
	-- place cannot post results for this one.
	local nonce = HttpService:GenerateGUID(false)
	local authenticatedSource, markers = string.gsub(harnessSource, "__ARBITER_NONCE__", nonce)
	local recording = ChangeHistoryService:TryBeginRecording("ArbiterRedTeam", spec.label)
	local ok, err = pcall(function()
		local existing = parentInst:FindFirstChild(spec.scriptName)
		local scriptInst: LuaSourceContainer
		if existing and existing:IsA(spec.className) then
			scriptInst = existing :: LuaSourceContainer
		else
			local created = Instance.new(spec.className) :: LuaSourceContainer
			created.Name = spec.scriptName
			created.Parent = parentInst
			scriptInst = created
		end
		ScriptEditorService:UpdateSourceAsync(scriptInst, function(_old: string): string?
			return authenticatedSource
		end)
	end)
	if recording then
		ChangeHistoryService:FinishRecording(
			recording,
			if ok then Enum.FinishRecordingOperation.Commit else Enum.FinishRecordingOperation.Cancel
		)
	end
	if not ok then
		return false, tostring(err)
	end
	rememberHarnessNonce(spec.slot, nonce)
	local msg = "Installed " .. spec.parentName .. "/" .. spec.scriptName
	if markers == 0 then
		msg ..= " (no __ARBITER_NONCE__ marker in the harness, so its results will not reach Arbiter)"
	end
	return true, msg
end

local function ackCommand(sessionToken: string, cmdId: any, applied: boolean, msg: string, verified: boolean?)
	pcall(function()
		HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. "/api/studio/ack",
			Method = "POST",
			Headers = loopbackHeaders(sessionToken, true),
			Body = HttpService:JSONEncode({
				id = cmdId,
				applied = applied,
				verified = verified,
				message = msg,
			}),
		})
	end)
end

-- A known action whose fields are missing or have the wrong type is refused with
-- an ack, so the host is not left waiting for one.
local function rejectCommand(sessionToken: string, cmd: { [string]: any }, msg: string, verified: boolean?)
	statusLabel.Text = " [ERR] " .. msg
	ackCommand(sessionToken, cmd.id, false, msg, verified)
end

local function handleCommand(sessionToken: string, cmd: { [string]: any })
	local action = cmd.action
	if action == "apply_patch" then
		if type(cmd.roblox_path) ~= "string" or type(cmd.patched_source) ~= "string" then
			rejectCommand(sessionToken, cmd, "Malformed apply_patch: roblox_path and patched_source must be strings", false)
			return
		end
		-- JSON null decodes to nil, which is the documented "unverified" case. Any
		-- other non-string value is a broken host, not an old one.
		local original = cmd.original_source
		if original ~= nil and type(original) ~= "string" then
			rejectCommand(sessionToken, cmd, "Malformed apply_patch: original_source must be a string", false)
			return
		end
		local expectedSource: string? = if type(original) == "string" then original else nil
		local applied, msg = applyVerifiedPatch(cmd.roblox_path, cmd.patched_source, expectedSource)
		local verified = applied and expectedSource ~= nil
		statusLabel.Text = (if not applied then " [ERR] " elseif verified then " [OK] " else " [OK, UNVERIFIED] ")
			.. msg
		ackCommand(sessionToken, cmd.id, applied, msg, verified)
		return
	end

	local spec = if type(action) == "string" then HARNESSES[action] else nil
	if spec then
		if type(cmd.harness_luau) ~= "string" then
			rejectCommand(sessionToken, cmd, "Malformed " .. action .. ": harness_luau must be a string")
			return
		end
		local applied, msg = installHarness(spec, cmd.harness_luau)
		statusLabel.Text = (if applied then " [" .. spec.tag .. "] " else " [ERR] ") .. msg
		ackCommand(sessionToken, cmd.id, applied, msg)
	end
	-- Unknown actions are ignored without an ack (see PROTOCOL.md).
end

local function pollOnce(sessionToken: string)
	if not RunService:IsEdit() or sessionToken == "" then
		return
	end
	local ok, resp = pcall(function()
		return HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. "/api/studio/next-command",
			Method = "GET",
			Headers = loopbackHeaders(sessionToken, false),
		})
	end)
	if not ok then
		linkState = "offline"
		statusLabel.Text = " [OFFLINE] Start Arbiter app on 127.0.0.1:49122"
		return
	end
	if resp.StatusCode == 401 then
		linkState = "auth"
		statusLabel.Text = " [AUTH] Invalid session token — paste token & click Pair"
		return
	end
	if linkState ~= "ok" then
		linkState = "ok"
		statusLabel.Text = " [CONNECTED] Listening on 127.0.0.1:49122..."
	end
	-- Body is nil on some failures, not only an empty string.
	local body = resp.Body
	if not resp.Success or body == nil or body == "" then
		return
	end
	local decodedOk, cmd = pcall(function()
		return HttpService:JSONDecode(body)
	end)
	if not decodedOk or type(cmd) ~= "table" then
		return
	end
	handleCommand(sessionToken, cmd)
end

-- Each loop owns a generation number. Re-opening the widget while an old loop is
-- still sleeping starts a new generation, and the old loop exits when it wakes
-- instead of polling alongside the new one.
local pollGeneration = 0

local function ensurePollLoop()
	if polling then
		return
	end
	polling = true
	pollGeneration += 1
	local generation = pollGeneration
	task.spawn(function()
		while polling and widget.Enabled and generation == pollGeneration do
			pollOnce(activeToken)
			task.wait(POLL_INTERVAL_SEC)
		end
		if generation == pollGeneration then
			polling = false
		end
	end)
end

traceBtn.MouseButton1Click:Connect(function()
	if recordingTrace then
		stopAndUploadTrace()
	else
		startTraceRecording()
	end
end)

saveBtn.MouseButton1Click:Connect(function()
	activeToken = string.gsub(tokenBox.Text, "^%s*(.-)%s*$", "%1")
	plugin:SetSetting("ArbiterSessionToken", activeToken)
	linkState = "unknown"
	if activeToken == "" then
		statusLabel.Text = " [WARN] Enter the Arbiter session token from the desktop app."
	else
		statusLabel.Text = " [PAIRED] Connecting to Arbiter on 127.0.0.1:49122..."
		ensurePollLoop()
	end
end)

-- The widget opens from the toolbar button, from its own close button (which
-- only closes), and by itself when Studio restores the last layout. Follow the
-- property so polling starts and stops in every case.
local function onWidgetEnabledChanged()
	scanBtn:SetActive(widget.Enabled)
	if widget.Enabled then
		if activeToken == "" then
			statusLabel.Text = " Paste your Arbiter session token & click Pair."
		else
			linkState = "unknown"
			statusLabel.Text = " Connecting to Arbiter on 127.0.0.1:49122..."
			ensurePollLoop()
		end
	else
		polling = false
	end
end

local widgetConn = widget:GetPropertyChangedSignal("Enabled"):Connect(onWidgetEnabledChanged)

scanBtn.Click:Connect(function()
	widget.Enabled = not widget.Enabled
end)

if widget.Enabled then
	onWidgetEnabledChanged()
end

-- `[Arbiter RedTeam:<nonce>] RESULTS_JSON=<json>` or `... TRACE_JSON=<json>`.
local HARNESS_LINE = "^%[Arbiter RedTeam:([%w%-]+)%] (%u+)_JSON=()"

local function isActiveNonce(nonce: string): boolean
	if nonce == legacyNonce then
		return true
	end
	for _, n in pairs(harnessNonces) do
		if n == nonce then
			return true
		end
	end
	return false
end

local logConn = LogService.MessageOut:Connect(function(message: string)
	if activeToken == "" then
		return
	end
	local nonce, kind, bodyStart = string.match(message, HARNESS_LINE)
	if not nonce or not kind or not bodyStart or not isActiveNonce(nonce) or forwardedNonces[nonce] then
		return
	end
	local endpoint = if kind == "RESULTS"
		then "/api/studio/redteam-result"
		elseif kind == "TRACE" then "/api/studio/trace"
		else nil
	if not endpoint then
		return
	end
	-- Claim the nonce before yielding on HTTP so a second line can't slip in.
	forwardedNonces[nonce] = true
	local jsonBody = string.sub(message, tonumber(bodyStart) or (#message + 1))

	local ok, resp = pcall(function()
		return HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. endpoint,
			Method = "POST",
			Headers = loopbackHeaders(activeToken, true),
			Body = jsonBody,
		})
	end)
	if ok and resp.Success then
		statusLabel.Text = if kind == "TRACE"
			then " [EXPLORE] Uploaded autonomous Phase-1 trace to Arbiter!"
			else " [REDTEAM] Posted verified Studio results to Arbiter!"
	else
		-- Not delivered: let the harness's next run (or this line, if printed again) through.
		forwardedNonces[nonce] = nil
		local detail = if ok then "HTTP " .. tostring(resp.StatusCode) else "Arbiter app not reachable"
		statusLabel.Text = " [ERR] Harness results not delivered (" .. detail .. ")"
	end
end)

plugin.Unloading:Connect(function()
	polling = false
	recordingTrace = false
	clearTraceConns()
	logConn:Disconnect()
	widgetConn:Disconnect()
end)
