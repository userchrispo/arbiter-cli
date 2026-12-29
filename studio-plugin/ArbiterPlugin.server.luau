--!strict
-- Arbiter Open-Source Roblox Studio Plugin (auditable, zero external internet access)
-- Strictly loopback 127.0.0.1:49122 with per-session Bearer token.
-- Local playtest comparison. Pair separately to use the legacy bridge.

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
	"Compare local playtests and review slow updates",
	"rbxassetid://4458901886",
	"Arbiter"
)

local widgetInfo = DockWidgetPluginGuiInfo.new(
	Enum.InitialDockState.Right, false, false, 384, 670, 320, 320
)
local widget = plugin:CreateDockWidgetPluginGuiAsync("ArbiterWorkbench", widgetInfo)
widget.Title = "Arbiter • Playtest"
scanBtn.ClickableWhenViewportHidden = true
scanBtn:SetActive(widget.Enabled)

-- Keep all UI in the Studio dock. No ScreenGui or place objects.
local rgb = Color3.fromRGB
local bg, panelColor, ink = rgb(18, 22, 32), rgb(30, 36, 50), rgb(244, 247, 252)
local dim, lineColor = rgb(182, 194, 215), rgb(52, 62, 83)
local mint, violet, amber = rgb(101, 230, 193), rgb(184, 169, 255), rgb(255, 190, 122)
local function rounded(control: GuiObject, radius: number)
	local corner = Instance.new("UICorner")
	corner.CornerRadius = UDim.new(0, radius)
	corner.Parent = control
end

local function block(parent: Instance, name: string, y: number, h: number, color: Color3)
	local frame = Instance.new("Frame")
	frame.Name = name
	frame.Position = UDim2.new(0, 0, 0, y)
	frame.Size = UDim2.new(1, 0, 0, h)
	frame.BorderSizePixel = 0
	frame.BackgroundColor3 = color
	frame.Parent = parent
	return frame
end

local function label(parent: Instance, name: string, y: number, h: number, text: string, size: number, color: Color3, bold: boolean?)
	local item = Instance.new("TextLabel")
	item.Name = name
	item.Position = UDim2.new(0, 0, 0, y)
	item.Size = UDim2.new(1, 0, 0, h)
	item.BackgroundTransparency = 1
	item.TextXAlignment = Enum.TextXAlignment.Left
	item.TextYAlignment = Enum.TextYAlignment.Center
	item.Font = if bold then Enum.Font.BuilderSansBold else Enum.Font.BuilderSans
	item.TextSize = size
	item.TextColor3 = color
	item.TextWrapped = true
	item.Text = text
	item.Parent = parent
	return item
end

local function button(parent: Instance, name: string, y: number, text: string, color: Color3)
	local item = Instance.new("TextButton")
	item.Name = name
	item.Position = UDim2.new(0, 0, 0, y)
	item.Size = UDim2.new(1, 0, 0, 38)
	item.BackgroundColor3 = color
	item.TextColor3 = if color == mint then bg else ink
	item.Font = Enum.Font.BuilderSansBold
	item.TextSize = 15
	item.Text = text
	rounded(item, 8)
	item.Parent = parent
	return item
end

local function field(parent: Instance, name: string, y: number, empty: string)
	local item = Instance.new("TextBox")
	item.Name = name
	item.Size = UDim2.new(1, 0, 0, 36)
	item.Position = UDim2.new(0, 0, 0, y)
	item.BackgroundColor3 = panelColor
	item.TextColor3 = ink
	item.PlaceholderColor3 = dim
	item.PlaceholderText = empty
	item.ClearTextOnFocus = false
	item.TextXAlignment = Enum.TextXAlignment.Left
	item.Font = Enum.Font.Code
	item.TextSize = 13
	item.Text = ""
	rounded(item, 6)
	item.Parent = parent
	return item
end

local scroll = Instance.new("ScrollingFrame")
scroll.Name = "Playtest"
scroll.Size = UDim2.new(1, 0, 1, 0)
scroll.BackgroundColor3 = bg
scroll.BorderSizePixel = 0
scroll.ScrollBarThickness = 5
scroll.ScrollBarImageColor3 = lineColor
scroll.ScrollingDirection = Enum.ScrollingDirection.Y
scroll.Parent = widget

local body = block(scroll, "Content", 0, 0, bg)
body.Position = UDim2.new(0, 16, 0, 0)
body.Size = UDim2.new(1, -32, 0, 0)
body.BackgroundTransparency = 1
for i, h in ipairs({8, 17, 12, 22}) do
	local bar = block(body, "Mark", 38 - h, h, mint)
	bar.Position = UDim2.new(0, (i - 1) * 6, 0, 38 - h)
	bar.Size = UDim2.new(0, 4, 0, h)
	rounded(bar, 2)
end
local wordmark = label(body, "Title", 12, 28, "Arbiter", 20, ink, true)
wordmark.Position = UDim2.new(0, 31, 0, 12)
wordmark.Size = UDim2.new(0, 108, 0, 28)
local localTag = label(body, "Mode", 13, 26, "LOCAL PLAYTEST", 11, mint, true)
localTag.TextXAlignment = Enum.TextXAlignment.Right
localTag.Position = UDim2.new(1, -136, 0, 13)
localTag.Size = UDim2.new(0, 136, 0, 26)
local verdict = label(body, "Verdict", 54, 34, "", 23, ink, true)
local hint = label(body, "Hint", 92, 60, "", 14, dim)
local profileBtn = button(body, "Record", 162, "Record playtest", mint)

local guide = block(body, "Guide", 218, 218, panelColor)
rounded(guide, 12)
local function step(index: number, title: string, description: string)
	local y = 12 + (index - 1) * 66
	local badge = label(guide, "Step", y, 32, tostring(index), 16, mint, true)
	badge.Size = UDim2.new(0, 46, 0, 32)
	badge.TextXAlignment = Enum.TextXAlignment.Center
	local heading = label(guide, "Action", y, 22, title, 15, ink, true)
	heading.Position = UDim2.new(0, 46, 0, y)
	heading.Size = UDim2.new(1, -56, 0, 22)
	local desc = label(guide, "Description", y + 22, 38, description, 13, dim)
	desc.Position = UDim2.new(0, 46, 0, y + 22)
	desc.Size = UDim2.new(1, -56, 0, 38)
end
step(1, "Play a short scene", "Pick something repeatable, like opening your shop.")
step(2, "Save your first result", "Stop recording, then choose Save as Before.")
step(3, "Try it again", "Make one change. Repeat the same action on the same device.")

local results = block(body, "Comparison", 218, 592, bg)
local function metric(side: number, name: string, color: Color3)
	local card = block(results, name, 0, 104, panelColor)
	card.Position = UDim2.new(side / 2, side * 4, 0, 0)
	card.Size = UDim2.new(0.5, -4, 0, 104)
	rounded(card, 10)
	local function row(y: number, height: number, size: number, shade: Color3, bold: boolean)
		local item = label(card, "Value", y, height, "", size, shade, bold)
		item.Position = UDim2.new(0, 12, 0, y)
		item.Size = UDim2.new(1, -24, 0, height)
		return item
	end
	local title = row(8, 22, 12, color, true)
	title.Text = name
	return row(30, 38, 21, ink, true), row(69, 26, 12, dim, false)
end
local beforeNumber, beforeInfo = metric(0, "BEFORE", violet)
local nowNumber, nowInfo = metric(1, "THIS RUN", mint)
label(results, "Guide", 111, 46, "95 out of 100 updates took this long or less. Lower means less waiting.", 13, dim)
local chartTitle = label(results, "ChartTitle", 165, 22, "Longest waits", 15, ink, true)
local function timeline(name: string, y: number, color: Color3)
	local key = label(results, name, y, 43, name, 12, color, true)
	key.Size = UDim2.new(0, 62, 0, 43)
	local plot = block(results, "Timeline", y, 43, panelColor)
	plot.Position = UDim2.new(0, 66, 0, y)
	plot.Size = UDim2.new(1, -66, 0, 43)
	local bars: {Frame} = {}
	for i = 1, 24 do
		local bar = block(plot, "Gap", 0, 0, color)
		bar.Visible = false
		bars[i] = bar
	end
	return bars
end
local beforeBars = timeline("Before", 196, violet)
local nowBars = timeline("This run", 245, mint)
label(results, "ChartGuide", 292, 40, "Each bar shows the longest wait in part of the run. Taller bars mean bigger pauses.", 13, dim)
local slowCount = label(results, "Waits", 336, 44, "", 14, ink, true)
local goalBtn = button(results, "Goal", 387, "Goal • 30 updates per second", panelColor)
local advice = label(results, "NextStep", 434, 62, "", 13, dim)
local pinBtn = button(body, "Save", 162, "Save as Before", mint)
pinBtn.Size = UDim2.new(0.54, -4, 0, 38)
local clearBtn = button(results, "Clear", 506, "Clear Before", lineColor)
local privacy = label(results, "Privacy", 551, 42, "", 12, dim)

local footer = block(body, "Options", 0, 0, bg)
local exportBtn = button(footer, "Export", 0, "Show recording data", panelColor)
local exportPanel = block(footer, "Data", 44, 94, bg)
exportPanel.Visible = false
local profileBox = field(exportPanel, "Recording", 3, "No recording yet")
label(exportPanel, "CopyHelp", 41, 48, "Select all and copy the JSON to a local file before leaving Play. Only needed for the CLI.", 13, dim)
local bridgeBtn = button(footer, "Bridge", 0, "Advanced • Studio bridge", panelColor)
local bridgePanel = block(footer, "BridgeSettings", 0, 210, bg)
bridgePanel.Visible = false
local statusLabel = label(bridgePanel, "Status", 0, 58, "Pairing allows a separate app to edit scripts. Leave this off to measure playtests.", 13, dim)
local tokenBox = field(bridgePanel, "Token", 64, "Session token")
local function settingString(key: string): string
	local ok, value = pcall(function() return plugin:GetSetting(key) end)
	return if ok and type(value) == "string" then value else ""
end
tokenBox.Text = settingString("ArbiterSessionToken")
tokenBox.Size = UDim2.new(1, -88, 0, 36)
local saveBtn = button(bridgePanel, "Pair", 64, "Pair", lineColor)
saveBtn.Position = UDim2.new(1, -80, 0, 64)
saveBtn.Size = UDim2.new(0, 80, 0, 36)
local traceBtn = button(bridgePanel, "Trace", 110, "Record Phase-1 Playtest Trace", lineColor)
local disclaimer = label(footer, "Scope", 0, 48, "Measures time between game updates. Screen frames and graphics need separate checks.", 12, dim)

local function layout()
	local bottom = if results.Visible then (if clearBtn.Visible then 826 else 776) else 456
	footer.Position = UDim2.new(0, 0, 0, bottom)
	exportBtn.Visible = profileBox.Text ~= ""
	local y = if exportBtn.Visible then 46 else 0
	if exportPanel.Visible then y += 98 end
	bridgeBtn.Position = UDim2.new(0, 0, 0, y)
	bridgePanel.Position = UDim2.new(0, 0, 0, y + 44)
	y += if bridgePanel.Visible then 204 else 44
	disclaimer.Position = UDim2.new(0, 0, 0, y)
	footer.Size = UDim2.new(1, 0, 0, y + 60)
	body.Size = UDim2.new(1, -32, 0, bottom + y + 60)
	scroll.CanvasSize = UDim2.new(0, 0, 0, bottom + y + 60)
end
exportBtn.MouseButton1Click:Connect(function()
	if profileBox.Text == "" then return end
	exportPanel.Visible = not exportPanel.Visible
	exportBtn.Text = if exportPanel.Visible then "Hide recording data" else "Show recording data"
	layout()
	if exportPanel.Visible then
		profileBox:CaptureFocus()
		profileBox.CursorPosition = #profileBox.Text + 1
		profileBox.SelectionStart = 1
	end
end)
local MAX_FRAMES = 1200
local activeToken = ""
local recordingTrace = false

-- Run only after capture stops. The recorder validates 100–1,200 intervals
-- in integer microseconds. Keep the original order for export and the chart.
local function summarizeCapture(frames: {number})
	local n = #frames
	local total, over, severe = 0, 0, 0
	local worst, worstIndex = 0, 1
	local bins: {number} = table.create(24, 0)
	for i, us in ipairs(frames) do
		total += us
		if us > 16670 then over += 1 end
		if us > 33340 then severe += 1 end
		if us > worst then
			worst, worstIndex = us, i
		end
		-- Each bar shows the longest gap for one group of consecutive updates.
		local bar = math.floor((i - 1) * 24 / n) + 1
		bins[bar] = math.max(bins[bar], us / 1000)
	end
	local sorted = table.clone(frames)
	table.sort(sorted)
	return {
		n = n,
		p50 = sorted[math.ceil(n * 50 / 100)] / 1000,
		p95 = sorted[math.ceil(n * 95 / 100)] / 1000,
		p99 = sorted[math.ceil(n * 99 / 100)] / 1000,
		worst = worst / 1000,
		worstIndex = worstIndex,
		over = over,
		severe = severe,
		mean = total / (1000 * n),
		bins = bins,
	}
end

type Summary = typeof(summarizeCapture({}))
local function compareCaptures(before: Summary, after: Summary)
	local delta = math.round((after.p95 - before.p95) * 1000) / 1000
	local title, tone = "Similar timing", "neutral"
	local detail = "The 95% mark moved by less than 0.01 ms. Repeat the same test."
	if delta == 0 then
		title = "Same 95% mark"
		detail = "The 95% mark stayed the same. Check the longest gap for brief spikes."
	end
	-- A similar p95 can hide an isolated hitch. Compare proportions when
	-- runs differ in length. A change in this pair cannot establish a cause.
	local faster = delta < 0
	local direction = if faster then 1 else -1
	local spike = math.round((after.worst - before.worst) * 1000) / 1000
	local conflicting = if direction * spike >= 0.01 then
		(if faster then "The longest wait grew." else "The longest wait shrank.")
	elseif direction * math.round((after.p50 - before.p50) * 1000) >= 10 then
		(if faster then "The typical gap grew." else "The typical gap shrank.")
	elseif direction * math.round((after.p99 - before.p99) * 1000) >= 10 then
		(if faster then "The 99% mark rose." else "The 99% mark fell.")
	elseif direction * (after.severe * before.n - before.severe * after.n) > 0 then
		(if faster then "Gaps over 33.34 ms were more common." else "Gaps over 33.34 ms were less common.")
	elseif direction * (after.over * before.n - before.over * after.n) > 0 then
		(if faster then "Gaps over 16.67 ms were more common." else "Gaps over 16.67 ms were less common.")
	else nil
	if math.abs(delta) >= 0.01 then
		local shift = string.format("The 95%% mark %s %.2f ms.", if faster then "fell" else "rose", math.abs(delta))
		if conflicting then
			title, detail = "Mixed results", shift .. " " .. conflicting
		else
			title = if faster then "Shorter waits" else "Longer waits"
			tone = if faster then "good" else "bad"
			detail = shift .. (if faster then " Shorter gaps can make movement feel smoother." else " Longer gaps can feel like stutters.")
		end
	elseif math.abs(spike) >= 0.01 then
		detail = string.format("The longest wait %s %.2f ms. Check for brief spikes.", if spike > 0 then "grew by" else "shrank by", math.abs(spike))
	end
	return {title = title, detail = detail, delta = delta, tone = tone}
end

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

type Sample = Summary & {context: string}
local BASELINE_SETTING = "ArbiterBeforeV1"

local function numberIn(n: any, low: number, high: number): boolean
	return type(n) == "number" and n >= low and n <= high
end

local function readSaved(): Sample?
	local ok, sample = pcall(function() return plugin:GetSetting(BASELINE_SETTING) end)
	if not ok or type(sample) ~= "table" then return nil end
	if sample.context ~= "client" and sample.context ~= "server" and sample.context ~= "run" then return nil end
	if not numberIn(sample.n, 100, MAX_FRAMES) or sample.n % 1 ~= 0 then return nil end
	if not numberIn(sample.worstIndex, 1, sample.n) or sample.worstIndex % 1 ~= 0 then return nil end
	if not numberIn(sample.over, 0, sample.n) or sample.over % 1 ~= 0 then return nil end
	if not numberIn(sample.severe, 0, sample.over) or sample.severe % 1 ~= 0 then return nil end
	if not numberIn(sample.worst, 0.001, 600000) or not numberIn(sample.mean, 0.001, sample.worst) then return nil end
	if not numberIn(sample.p99, 0.001, sample.worst) or not numberIn(sample.p95, 0.001, sample.p99)
		or not numberIn(sample.p50, 0.001, sample.p95) then return nil end
	if type(sample.bins) ~= "table" then return nil end
	-- Studio settings convert array keys to strings. Use explicit named fields.
	local bins: {number} = {}
	local maximum = 0
	for i = 1, 24 do
		local gap = sample.bins["b" .. i]
		if not numberIn(gap, 0.001, sample.worst) then return nil end
		bins[i] = gap
		maximum = math.max(maximum, gap)
	end
	if maximum ~= sample.worst then return nil end
	sample.bins = bins
	return sample
end

local target60 = false
local savedSample = readSaved()
local currentSample: Sample? = nil
local stopProfile: ((string?) -> ())? = nil

local function duration(ms: number): string
	if ms >= 1000 then return string.format("%.2f s", ms / 1000) end
	if ms < 0.01 then return "<0.01 ms" end
	return string.format("%.2f ms", ms)
end

local function displayRun(sample: Sample?, value: TextLabel, info: TextLabel, bars: {Frame}, ceiling: number)
	value.Text = if sample then duration(sample.p95) else "—"
	info.Text = if sample then string.format("%d updates", sample.n) else "No sample"
	for i, bar in ipairs(bars) do
		bar.Visible = sample ~= nil
		if sample then
			local h = math.max(1, math.round(43 * sample.bins[i] / ceiling))
			bar.Size = UDim2.new(1 / 24, -2, 0, h)
			bar.Position = UDim2.new((i - 1) / 24, 1, 1, -h)
		end
	end
end

local function refresh(message: string?)
	local before, after = savedSample, currentSample
	local sample = after or before
	-- Immediately after pinning, display that run once under Before.
	if before == after then after = nil end
	guide.Visible = sample == nil
	results.Visible = sample ~= nil
	pinBtn.Visible = after ~= nil and before == nil and not stopProfile
	clearBtn.Visible = before ~= nil and not stopProfile
	verdict.TextColor3 = ink
	localTag.Text = if sample then string.upper(sample.context) .. " • LOCAL" else "LOCAL PLAYTEST"
	profileBtn.Text = if before then "Record another run" elseif after then "Record again" else "Record playtest"
	profileBtn.BackgroundColor3 = if pinBtn.Visible then lineColor else mint
	profileBtn.TextColor3 = if pinBtn.Visible then ink else bg
	profileBtn.Position = if pinBtn.Visible then UDim2.new(0.54, 4, 0, 162) else UDim2.new(0, 0, 0, 162)
	profileBtn.Size = if pinBtn.Visible then UDim2.new(0.46, -4, 0, 38) else UDim2.new(1, 0, 0, 38)
	if sample then
		local maximum = math.max(33.34, if before then before.worst else 0, if after then after.worst else 0)
		displayRun(before, beforeNumber, beforeInfo, beforeBars, maximum)
		displayRun(after, nowNumber, nowInfo, nowBars, maximum)
		chartTitle.Text = "Longest waits • " .. duration(maximum) .. " scale"
		goalBtn.Text = if target60 then "Goal 60/s • Compare at 30/s" else "Goal 30/s • Compare at 60/s"
		local budget = if target60 then "Over 16.67 ms   " else "Over 33.34 ms   "
		local function rate(item: Sample)
			return string.format("%.1f%%", (if target60 then item.over else item.severe) * 100 / item.n)
		end
		if before and after then
			local change = compareCaptures(before, after)
			verdict.Text, hint.Text = change.title, change.detail
			verdict.TextColor3 = if change.tone == "good" then mint elseif change.tone == "bad" then amber else ink
			slowCount.Text = "Longest wait   " .. duration(before.worst) .. " → " .. duration(after.worst)
				.. "\n" .. budget .. rate(before) .. " → " .. rate(after)
			advice.Text = if change.tone == "good" then "Check the same scene again. Make sure motion, controls and effects still feel right."
				elseif change.tone == "bad" then "Undo the edit in a copy. Repeat the action and check if the longer waits disappear."
				else "Repeat with the same scene, device and settings. Use MicroProfiler to investigate any spikes."
		else
			verdict.Text = if before then "Before saved" else "Playtest recorded"
			hint.Text = if before then "Repeat the same action in this place after the edit. Keep the device, graphics and test length the same."
				else "Save this result as Before, then change one thing and repeat the same action."
			slowCount.Text = "Longest wait   " .. duration(sample.worst) .. "\n" .. budget .. rate(sample) .. " of updates"
			advice.Text = "A long gap can feel like a stutter. Check the same moment in Studio’s MicroProfiler to see what was busy."
		end
		privacy.Position = UDim2.new(0, 0, 0, if clearBtn.Visible then 551 else 498)
		privacy.Text = if before then "One local summary shared across places. Clear it before testing a different game."
			else "Saves one timing summary in your Studio settings. No game data or scripts."
	else
		verdict.Text = "How smooth is play?"
		hint.Text = "Press Play in Studio, then record a short action. See how long your game waits between updates."
	end
	if stopProfile then
		verdict.Text = "Recording…"
		profileBtn.Text = "Stop and review"
		profileBtn.BackgroundColor3 = amber
		hint.Text = "Repeat your action. Stop after at least 100 updates. Recording ends automatically at 1,200."
	elseif message then
		hint.Text = message
		verdict.TextColor3 = amber
	end
	layout()
end

goalBtn.MouseButton1Click:Connect(function()
	target60 = not target60
	refresh(nil)
end)

local function saveBefore(value: Sample?)
	local stored: any = false
	if value then
		stored = table.clone(value)
		stored.bins = {}
		for i, gap in ipairs(value.bins) do stored.bins["b" .. i] = gap end
	end
	local ok = pcall(function() plugin:SetSetting(BASELINE_SETTING, stored) end)
	if ok and value then
		local readBack = readSaved()
		if readBack then
			for key, expected in pairs(value :: any) do
				if key == "mean" then
					if math.abs(readBack.mean - value.mean) > 1e-6 then ok = false end
				elseif key ~= "bins" and (readBack :: any)[key] ~= expected then
					ok = false
				end
			end
			for i = 1, 24 do
				if value.bins[i] ~= readBack.bins[i] then ok = false end
			end
		else
			ok = false
		end
	elseif ok then
		-- A failed GetSetting can return nil. Confirm an explicit empty marker.
		local success, empty = pcall(function() return plugin:GetSetting(BASELINE_SETTING) end)
		ok = success and empty == false
	end
	if ok then
		savedSample = value
		refresh(nil)
	else
		refresh("Studio could not confirm this change. Close other Studio windows and retry.")
	end
end

pinBtn.MouseButton1Click:Connect(function()
	if currentSample and not savedSample and not stopProfile then saveBefore(currentSample) end
end)
clearBtn.MouseButton1Click:Connect(function()
	if savedSample and not stopProfile then saveBefore(nil) end
end)
refresh(nil)

profileBtn.MouseButton1Click:Connect(function()
	if stopProfile then
		stopProfile(nil)
		return
	end
	if recordingTrace or activeToken ~= "" then
		refresh("Stop tracing and clear the pairing token before recording a local playtest.")
		return
	end
	local context = playContext()
	if not context then
		refresh("Click Play or resume a Studio playtest first. Choose one client or server view.")
		return
	end
	if savedSample and savedSample.context ~= context then
		refresh("Before used the " .. savedSample.context .. " view. Use that view again, or clear Before to start over.")
		return
	end
	local supported, state = pcall(function()
		return RunService:GetPropertyChangedSignal("RunState")
	end)
	if not supported then
		refresh("Update Studio to capture playtest state changes.")
		return
	end

	local frames: {number} = table.create(MAX_FRAMES)
	local start = snapshotStats()
	local heartbeat: RBXScriptConnection
	local runState: RBXScriptConnection
	local count = -1
	local function finish(reason: string?)
		if stopProfile ~= finish then return end
		heartbeat:Disconnect()
		runState:Disconnect()
		stopProfile = nil
		if not reason and playContext() ~= context then
			reason = "The playtest view changed. Record again."
		end
		if reason or count < 100 then
			refresh(reason or "That was too short. Record at least 100 updates, then stop.")
			return
		end
		local last = snapshotStats()
		local sample = summarizeCapture(frames)
		local completeSample = sample :: Sample
		completeSample.context = context
		currentSample = completeSample
		local ok, complete = pcall(function()
			local json = HttpService:JSONEncode({
				schema = "arbiter.heartbeat.v1",
				context = context,
				frames_us = frames,
				start = start,
				finish = last,
			})
			profileBox.Text = json
			return profileBox.Text == json
		end)
		if ok and complete then
			refresh(nil)
		else
			profileBox.Text = ""
			refresh("The chart is ready. For a complete JSON export, try a shorter recording.")
		end
	end

	profileBox.Text = ""
	exportPanel.Visible = false
	exportBtn.Text = "Show recording data"
	currentSample = nil
	stopProfile = finish
	runState = state:Connect(function()
		finish("Playtest paused or stopped. Record again.")
	end)
	heartbeat = RunService.Heartbeat:Connect(function(dt: number)
		if stopProfile ~= finish then return end
		count += 1
		if count == 0 then return end -- Ignore setup.
		local us = math.round(dt * 1000000)
		if not (us >= 1 and us <= 600000000) then
			finish("Invalid timing data. Record again.")
			return
		end
		frames[count] = us
		if count == MAX_FRAMES then finish(nil) end
	end)
	refresh(nil)
end)

widget:GetPropertyChangedSignal("Enabled"):Connect(function()
	scanBtn:SetActive(widget.Enabled)
	if not widget.Enabled and stopProfile then
		stopProfile("The window closed. Recording cancelled.")
	end
end)

-- A remembered token alone never starts a network session.
local activeRedTeamNonce = settingString("ArbiterRedTeamNonce")
local polling = false
local generation = 0
local function stopPolling()
	generation += 1
	polling = false
end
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

local function pollOnce(sessionToken: string, session: number)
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
	-- A pending bridge request may outlive pairing or a Studio mode change.
	if session ~= generation or not polling or activeToken ~= sessionToken
		or not widget.Enabled or stopProfile or not RunService:IsEdit() then return end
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
	if polling or activeToken == "" then
		return
	end
	polling = true
	local session = generation
	task.spawn(function()
		while polling and session == generation and widget.Enabled and activeToken ~= "" do
			pollOnce(activeToken, session)
			task.wait(POLL_INTERVAL_SEC)
		end
		if generation == session then polling = false end
	end)
end

traceBtn.MouseButton1Click:Connect(function()
	if stopProfile then
		statusLabel.Text = "Finish your playtest recording first."
		return
	end
	if recordingTrace then
		stopAndUploadTrace()
	else
		startTraceRecording()
	end
end)

saveBtn.MouseButton1Click:Connect(function()
	if stopProfile then
		statusLabel.Text = "Finish your playtest recording first."
		return
	end
	stopPolling()
	activeToken = string.gsub(tokenBox.Text, "^%s*(.-)%s*$", "%1")
	pcall(function() plugin:SetSetting("ArbiterSessionToken", activeToken) end)
	if activeToken == "" then
		statusLabel.Text = " Disconnected. Pairing allows a separate app to edit scripts."
	else
		statusLabel.Text = " [PAIRED] Listening on 127.0.0.1:49122..."
		ensurePollLoop()
	end
end)

bridgeBtn.MouseButton1Click:Connect(function()
	bridgePanel.Visible = not bridgePanel.Visible
	bridgeBtn.Text = if bridgePanel.Visible then "Hide Studio bridge" else "Advanced • Studio bridge"
	layout()
end)

scanBtn.Click:Connect(function()
	widget.Enabled = not widget.Enabled
	if widget.Enabled then
		if activeToken == "" then
			statusLabel.Text = " Pairing allows a separate app to edit scripts. Leave this off to measure playtests."
		else
			statusLabel.Text = " [CONNECTED] Listening on 127.0.0.1:49122..."
			ensurePollLoop()
		end
	else
		stopPolling()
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
	stopPolling()
	recordingTrace = false
	clearTraceConns()
	logConn:Disconnect()
end)
