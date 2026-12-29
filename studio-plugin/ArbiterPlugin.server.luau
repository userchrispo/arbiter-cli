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

local toolbar = plugin:CreateToolbar("Arbiter")
local scanBtn = toolbar:CreateButton(
	"Arbiter",
	"Open the local Heartbeat recorder, Trace Recorder and patch bridge",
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
local widget = plugin:CreateDockWidgetPluginGui("ArbiterWorkbench", widgetInfo)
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

-- Local-only capture. This never calls the bridge or modifies the game.
local MAX_FRAMES = 1200
local profileBtn = Instance.new("TextButton")
profileBtn.Size = UDim2.new(1, -24, 0, 34)
profileBtn.Position = UDim2.new(0, 12, 0, 186)
profileBtn.BackgroundColor3 = Color3.fromRGB(15, 118, 110)
profileBtn.TextColor3 = Color3.fromRGB(255, 255, 255)
profileBtn.Font = Enum.Font.SourceSansBold
profileBtn.TextSize = 14
profileBtn.Text = "Record Heartbeat (local)"
profileBtn.Parent = widget

local profileBox = Instance.new("TextBox")
profileBox.Size = UDim2.new(1, -24, 0, 34)
profileBox.Position = UDim2.new(0, 12, 0, 228)
profileBox.BackgroundColor3 = Color3.fromRGB(39, 39, 42)
profileBox.TextColor3 = Color3.fromRGB(244, 244, 245)
profileBox.ClearTextOnFocus = false
profileBox.TextXAlignment = Enum.TextXAlignment.Left
profileBox.Font = Enum.Font.Code
profileBox.TextSize = 12
profileBox.Text = ""
profileBox.PlaceholderText = "Playtest first. No pairing needed."
profileBox.Parent = widget

local function snapshotStats()
	local ok, snapshot = pcall(function()
		local stats = game:GetService("Stats")
		local values = {
			memory_mb = stats:GetTotalMemoryUsageMb(),
			instances = stats.InstanceCount,
			data_receive_kbps = stats.DataReceiveKbps,
			data_send_kbps = stats.DataSendKbps,
		}
		for _, value in pairs(values) do
			if not (value >= 0 and value < math.huge) then return nil end
		end
		return values
	end)
	return if ok then snapshot else nil
end

local function playContext(): string?
	if not RunService:IsStudio() or not RunService:IsRunning() then return nil end
	if RunService:IsClient() == RunService:IsServer() then return nil end
	return if RunService:IsRunMode() then "run" elseif RunService:IsClient() then "client" else "server"
end

local stopProfile: ((string?) -> ())? = nil

profileBtn.MouseButton1Click:Connect(function()
	if stopProfile then
		stopProfile(nil)
		return
	end
	local context = playContext()
	if not context then
		statusLabel.Text = " Start or resume a Studio playtest first. No token needed."
		return
	end
	local supported, state = pcall(function()
		return RunService:GetPropertyChangedSignal("RunState")
	end)
	if not supported then
		statusLabel.Text = " Update Studio to capture RunState changes."
		return
	end

	local frames: { number } = table.create(MAX_FRAMES)
	local start = snapshotStats()
	local heartbeat: RBXScriptConnection
	local runState: RBXScriptConnection
	local count = -1 -- Discard the first interval, which includes setup.
	local function finish(reason: string?)
		if stopProfile ~= finish then return end
		heartbeat:Disconnect()
		runState:Disconnect()
		stopProfile = nil
		profileBtn.Text = "Record Heartbeat (local)"
		if not reason and playContext() ~= context then
			reason = " Playtest context changed. Record again."
		end
		if reason or count < 100 then
			statusLabel.Text = reason or " Too short. Record at least 100 frames."
			return
		end
		local ok, complete = pcall(function()
			local json = HttpService:JSONEncode({
				schema = "arbiter.heartbeat.v1",
				context = context,
				frames_us = frames,
				start = start,
				finish = snapshotStats(),
			})
			profileBox.Text = json
			return profileBox.Text == json
		end)
		if ok and complete then
			statusLabel.Text = " " .. count .. " " .. context .. " frames. Select all JSON below and copy to a file before ending Play."
		else
			profileBox.Text = ""
			statusLabel.Text = " Could not export JSON. Try a shorter capture."
		end
	end

	profileBox.Text = ""
	profileBtn.Text = "Stop Heartbeat"
	statusLabel.Text = " Recording " .. context .. ". Stop after 100 frames or wait for 1,200."
	stopProfile = finish
	runState = state:Connect(function()
		finish(" Playtest paused or stopped. Record again.")
	end)
	heartbeat = RunService.Heartbeat:Connect(function(dt: number)
		if stopProfile ~= finish then return end
		count += 1
		if count == 0 then return end
		local us = math.round(dt * 1000000)
		if not (us >= 1 and us <= 600000000) then
			finish(" Invalid interval. Record again.")
			return
		end
		frames[count] = us
		if count == MAX_FRAMES then finish(nil) end
	end)
end)

widget:GetPropertyChangedSignal("Enabled"):Connect(function()
	if not widget.Enabled and stopProfile then
		stopProfile(" Workbench closed. Capture cancelled.")
	end
end)

local activeToken: string = tokenBox.Text
local activeRedTeamNonce: string = tostring(plugin:GetSetting("ArbiterRedTeamNonce") or "")
local polling = false
local recordingTrace = false
local traceStartClock = 0
local traceInitialEconomy: { [string]: number } = {}
local traceEvents: { any } = {}
local traceConns: { RBXScriptConnection } = {}

local function findScriptByPath(robloxPath: string): LuaSourceContainer?
	local current: Instance = game
	for segment in string.gmatch(robloxPath, "[^/]+") do
		local nextInst = current:FindFirstChild(segment)
		if not nextInst then
			return nil
		end
		current = nextInst
	end
	if current:IsA("LuaSourceContainer") then
		return current
	end
	return nil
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
	table.insert(
		traceConns,
		ProximityPromptService.PromptTriggered:Connect(function(prompt: ProximityPrompt, _player: Player)
			pushTraceEvent("proximity_prompt", prompt:GetFullName(), prompt.Name, { prompt.ActionText })
		end)
	)

	-- Hook server-side RemoteEvents & ClickDetectors during Studio Play Solo
	if RunService:IsServer() then
		for _, desc in ipairs(ReplicatedStorage:GetDescendants()) do
			if desc:IsA("RemoteEvent") then
				table.insert(
					traceConns,
					desc.OnServerEvent:Connect(function(_player: Player, ...: any)
						pushTraceEvent("remote_event", desc:GetFullName(), desc.Name, { ... })
					end)
				)
			end
		end
	end

	for _, desc in ipairs(workspace:GetDescendants()) do
		if desc:IsA("ClickDetector") then
			table.insert(
				traceConns,
				desc.MouseClick:Connect(function(_player: Player)
					pushTraceEvent("click_detector", desc:GetFullName(), desc.Name, {})
				end)
			)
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
			Headers = {
				["Content-Type"] = "application/json",
				["Authorization"] = "Bearer " .. activeToken,
			},
			Body = HttpService:JSONEncode(payload),
		})
	end)
	if ok and resp.Success then
		statusLabel.Text = " [OK] Uploaded " .. tostring(#traceEvents) .. " trace events to Arbiter!"
	else
		statusLabel.Text = " [ERR] Failed to upload trace to 127.0.0.1:49122"
	end
end

--- Applies a full_moon-verified patch inside Studio wrapped in ChangeHistoryService
--- so Ctrl+Z cleanly reverts the edit.
local function applyVerifiedPatch(robloxPath: string, patchedSource: string): (boolean, string)
	local target = findScriptByPath(robloxPath)
	if not target then
		return false, "Script not found in DataModel: " .. robloxPath
	end

	local recording = ChangeHistoryService:TryBeginRecording("ArbiterPatch", "Arbiter lossless security patch")
	local ok, err = pcall(function()
		ScriptEditorService:UpdateSourceAsync(target, function(_oldSource: string)
			return patchedSource
		end)
	end)

	if recording then
		ChangeHistoryService:FinishRecording(
			recording,
			if ok then Enum.FinishRecordingOperation.Commit else Enum.FinishRecordingOperation.Cancel
		)
	end

	if ok then
		return true, "Patched " .. robloxPath .. " (Ctrl+Z undoable)"
	end
	return false, tostring(err)
end

local function installHarnessScript(
	parentInst: Instance,
	scriptName: string,
	className: string,
	harnessSource: string,
	label: string
): (boolean, string)
	local nonce = if activeRedTeamNonce ~= "" then activeRedTeamNonce else HttpService:GenerateGUID(false)
	local authenticatedSource = string.gsub(harnessSource, "__ARBITER_NONCE__", nonce)
	local recording = ChangeHistoryService:TryBeginRecording("ArbiterRedTeam", label)
	local ok, err = pcall(function()
		local existing = parentInst:FindFirstChild(scriptName)
		local scriptInst: LuaSourceContainer
		if existing and existing:IsA(className) then
			scriptInst = existing :: LuaSourceContainer
		else
			local created = Instance.new(className) :: LuaSourceContainer
			created.Name = scriptName
			created.Parent = parentInst
			scriptInst = created
		end
		ScriptEditorService:UpdateSourceAsync(scriptInst, function(_old: string)
			return authenticatedSource
		end)
	end)
	if recording then
		ChangeHistoryService:FinishRecording(
			recording,
			if ok then Enum.FinishRecordingOperation.Commit else Enum.FinishRecordingOperation.Cancel
		)
	end
	if ok then
		activeRedTeamNonce = nonce
		plugin:SetSetting("ArbiterRedTeamNonce", nonce)
		return true, "Installed " .. parentInst.Name .. "/" .. scriptName
	end
	return false, tostring(err)
end

local function installRedTeamHarness(harnessSource: string): (boolean, string)
	local sps = StarterPlayer:FindFirstChild("StarterPlayerScripts")
	if not sps then
		return false, "StarterPlayerScripts not found"
	end
	return installHarnessScript(sps, "ArbiterRedTeamHarness", "LocalScript", harnessSource, "Install Arbiter Red-Team harness")
end

local function installExplorerHarness(harnessSource: string): (boolean, string)
	local sps = StarterPlayer:FindFirstChild("StarterPlayerScripts")
	if not sps then
		return false, "StarterPlayerScripts not found"
	end
	return installHarnessScript(sps, "ArbiterExplorerHarness", "LocalScript", harnessSource, "Install Arbiter Autonomous Explorer")
end

local function installCollusionHarness(harnessSource: string): (boolean, string)
	return installHarnessScript(ServerScriptService, "ArbiterCollusionHarness", "Script", harnessSource, "Install Arbiter 2-Client Collusion harness")
end

local function ackCommand(sessionToken: string, cmdId: any, applied: boolean, msg: string)
	pcall(function()
		HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. "/api/studio/ack",
			Method = "POST",
			Headers = {
				["Content-Type"] = "application/json",
				["Authorization"] = "Bearer " .. sessionToken,
			},
			Body = HttpService:JSONEncode({
				id = cmdId,
				applied = applied,
				message = msg,
			}),
		})
	end)
end

local function pollOnce(sessionToken: string)
	if not RunService:IsEdit() or sessionToken == "" then
		return
	end
	local ok, resp = pcall(function()
		return HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. "/api/studio/next-command",
			Method = "GET",
			Headers = {
				["Authorization"] = "Bearer " .. sessionToken,
			},
		})
	end)
	if not ok then
		statusLabel.Text = " [OFFLINE] Start Arbiter app on 127.0.0.1:49122"
		return
	end
	if resp.StatusCode == 401 then
		statusLabel.Text = " [AUTH] Invalid session token — paste token & click Pair"
		return
	end
	if not resp.Success or resp.Body == "" then
		return
	end
	local decodedOk, cmd = pcall(function()
		return HttpService:JSONDecode(resp.Body)
	end)
	if not decodedOk or type(cmd) ~= "table" then
		return
	end
	if cmd.action == "apply_patch" and type(cmd.roblox_path) == "string" and type(cmd.patched_source) == "string" then
		local applied, msg = applyVerifiedPatch(cmd.roblox_path, cmd.patched_source)
		statusLabel.Text = (if applied then " [OK] " else " [ERR] ") .. msg
		ackCommand(sessionToken, cmd.id, applied, msg)
	elseif cmd.action == "run_redteam_harness" and type(cmd.harness_luau) == "string" then
		local applied, msg = installRedTeamHarness(cmd.harness_luau)
		statusLabel.Text = (if applied then " [REDTEAM] " else " [ERR] ") .. msg
		ackCommand(sessionToken, cmd.id, applied, msg)
	elseif cmd.action == "run_explorer_harness" and type(cmd.harness_luau) == "string" then
		local applied, msg = installExplorerHarness(cmd.harness_luau)
		statusLabel.Text = (if applied then " [EXPLORE] " else " [ERR] ") .. msg
		ackCommand(sessionToken, cmd.id, applied, msg)
	elseif cmd.action == "run_collusion_harness" and type(cmd.harness_luau) == "string" then
		local applied, msg = installCollusionHarness(cmd.harness_luau)
		statusLabel.Text = (if applied then " [COLLUSION] " else " [ERR] ") .. msg
		ackCommand(sessionToken, cmd.id, applied, msg)
	end
end

local function ensurePollLoop()
	if polling then
		return
	end
	polling = true
	task.spawn(function()
		while polling and widget.Enabled do
			pollOnce(activeToken)
			task.wait(POLL_INTERVAL_SEC)
		end
		polling = false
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
	if activeToken == "" then
		statusLabel.Text = " [WARN] Enter the Arbiter session token from the desktop app."
	else
		statusLabel.Text = " [PAIRED] Listening on 127.0.0.1:49122..."
		ensurePollLoop()
	end
end)

scanBtn.Click:Connect(function()
	widget.Enabled = not widget.Enabled
	if widget.Enabled then
		if activeToken == "" then
			statusLabel.Text = " Record Heartbeat during Play. Pair only for the patch and trace bridge."
		else
			statusLabel.Text = " [CONNECTED] Listening on 127.0.0.1:49122..."
			ensurePollLoop()
		end
	else
		polling = false
	end
end)

local logConn = LogService.MessageOut:Connect(function(message: string, _msgType: Enum.MessageType)
	if activeToken == "" or activeRedTeamNonce == "" then
		return
	end
	local resultsPrefix = "[Arbiter RedTeam:" .. activeRedTeamNonce .. "] RESULTS_JSON="
	local tracePrefix = "[Arbiter RedTeam:" .. activeRedTeamNonce .. "] TRACE_JSON="
	local endpoint = ""
	local jsonBody = ""

	local rPos = string.find(message, resultsPrefix, 1, true)
	if rPos then
		endpoint = "/api/studio/redteam-result"
		jsonBody = string.sub(message, rPos + #resultsPrefix)
	else
		local tPos = string.find(message, tracePrefix, 1, true)
		if tPos then
			endpoint = "/api/studio/trace"
			jsonBody = string.sub(message, tPos + #tracePrefix)
		else
			return
		end
	end

	pcall(function()
		HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. endpoint,
			Method = "POST",
			Headers = {
				["Content-Type"] = "application/json",
				["Authorization"] = "Bearer " .. activeToken,
			},
			Body = jsonBody,
		})
	end)
	statusLabel.Text = if endpoint == "/api/studio/trace"
		then " [EXPLORE] Uploaded autonomous Phase-1 trace to Arbiter!"
		else " [REDTEAM] Posted verified Studio results to Arbiter!"
end)

plugin.Unloading:Connect(function()
	if stopProfile then stopProfile(" Unloading") end
	polling = false
	recordingTrace = false
	clearTraceConns()
	logConn:Disconnect()
end)
