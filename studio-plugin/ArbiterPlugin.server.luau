--!strict
-- Arbiter Open-Source Roblox Studio Plugin (<160 LOC, auditable)
-- Zero external internet access: strictly loopback 127.0.0.1:49122 with per-session Bearer token.
-- Defaults to READ-ONLY mode (no ScriptInjection needed to inspect) and <8 req/min Team-Create-safe polling.

local ChangeHistoryService = game:GetService("ChangeHistoryService")
local HttpService = game:GetService("HttpService")
local RunService = game:GetService("RunService")
local ScriptEditorService = game:GetService("ScriptEditorService")

local LOOPBACK_BASE = "http://127.0.0.1:49122"
local POLL_INTERVAL_SECONDS = 8 -- < 8 req/min idle to stay far below Team Create HttpService caps
local READ_ONLY_DEFAULT = true

local toolbar = plugin:CreateToolbar("Arbiter")
local scanBtn = toolbar:CreateButton(
	"Arbiter",
	"Open Arbiter local security workbench & Studio fuzzer",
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
statusLabel.Size = UDim2.new(1, -24, 0, 88)
statusLabel.Position = UDim2.new(0, 12, 0, 12)
statusLabel.BackgroundColor3 = Color3.fromRGB(24, 24, 27)
statusLabel.TextColor3 = Color3.fromRGB(244, 244, 245)
statusLabel.TextWrapped = true
statusLabel.TextXAlignment = Enum.TextXAlignment.Left
statusLabel.Font = Enum.Font.Code
statusLabel.TextSize = 13
statusLabel.Text = " Arbiter idle (Read-Only mode | loopback 127.0.0.1:49122)"
statusLabel.Parent = widget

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

--- Applies a full_moon-verified patch inside Studio wrapped in ChangeHistoryService
--- so Ctrl+Z cleanly reverts the edit. Only runs when Read-Only mode is explicitly disabled.
local function applyVerifiedPatch(robloxPath: string, patchedSource: string): (boolean, string)
	local allowWrites = plugin:GetSetting("ArbiterAllowWrites") == true
	if READ_ONLY_DEFAULT and not allowWrites then
		return false, "Blocked: Read-Only mode active (enable ArbiterAllowWrites or apply via Git/Rojo)"
	end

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

local lastPoll = 0
local function pollOnce(sessionToken: string)
	if not RunService:IsEdit() then
		return
	end
	if sessionToken == "" then
		statusLabel.Text = " Pairing required: copy per-session token from Arbiter Desktop Workbench."
		return
	end
	local now = os.clock()
	if now - lastPoll < POLL_INTERVAL_SECONDS then
		return
	end
	lastPoll = now

	local ok, resp = pcall(function()
		return HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. "/api/studio/next-command",
			Method = "GET",
			Headers = {
				["Authorization"] = "Bearer " .. sessionToken,
			},
		})
	end)
	if not ok or not resp.Success or resp.Body == "" then
		statusLabel.Text = " Bridge offline or invalid pairing token (127.0.0.1:49122)."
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
	else
		statusLabel.Text = " Connected (Read-Only safe | <8 req/min Team Create poll)."
	end
end

scanBtn.Click:Connect(function()
	widget.Enabled = not widget.Enabled
	pollOnce(plugin:GetSetting("ArbiterSessionToken") or "")
end)
