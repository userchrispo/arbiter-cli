--!strict
-- Arbiter Open-Source Roblox Studio Plugin (<200 LOC, auditable)
-- Zero external internet access: strictly loopback 127.0.0.1:49122 with per-session Bearer token.

local ChangeHistoryService = game:GetService("ChangeHistoryService")
local HttpService = game:GetService("HttpService")
local RunService = game:GetService("RunService")
local ScriptEditorService = game:GetService("ScriptEditorService")

local LOOPBACK_BASE = "http://127.0.0.1:49122"
local POLL_INTERVAL_SEC = 1.5

local toolbar = plugin:CreateToolbar("Arbiter")
local scanBtn = toolbar:CreateButton(
	"Arbiter",
	"Open Arbiter local security workbench & Studio patch bridge",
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

local activeToken: string = tokenBox.Text
local polling = false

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
			statusLabel.Text = " Paste your Arbiter session token & click Pair."
		else
			statusLabel.Text = " [CONNECTED] Listening on 127.0.0.1:49122..."
			ensurePollLoop()
		end
	else
		polling = false
	end
end)

plugin.Unloading:Connect(function()
	polling = false
end)
