--!strict
-- Arbiter Open-Source Roblox Studio Plugin (auditable, zero external internet access)
-- Loopback only. The optional user-started AI helper on port 49123 can send
-- the displayed question to the selected provider on an explicit click.
-- Local playtest comparison. Pair separately to use the legacy bridge.

local ChangeHistoryService = game:GetService("ChangeHistoryService")
local HttpService = game:GetService("HttpService")

-- Request headers typed for HttpService:RequestAsync (a table literal would be
-- inferred as a sealed table, which the checker won't pass as headers).
local function httpHeaders(values: { [string]: string | Secret }): { [string]: string | Secret }
	return values
end

local function loopbackHeaders(sessionToken: string, withJsonBody: boolean): { [string]: string | Secret }
	local headers: { [string]: string | Secret } = { Authorization = "Bearer " .. sessionToken }
	if withJsonBody then
		headers["Content-Type"] = "application/json"
	end
	return headers
end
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

local optimizationRule: any = nil -- BUNDLE_RULE
local loadModule: any = nil -- BUNDLE_LOAD
local latestLoad: any = nil
local stopProfile: ((string?) -> ())? = nil
local widgetInfo = DockWidgetPluginGuiInfo.new(
	Enum.InitialDockState.Float, false, false, 780, 500, 320, 320
)
local widget = plugin:CreateDockWidgetPluginGuiAsync("ArbiterPlaytestV2", widgetInfo)
widget.Title = "Arbiter Playtest"
scanBtn.ClickableWhenViewportHidden = true
scanBtn:SetActive(widget.Enabled)

-- All graphics belong to the Studio dock. No game UI or per-frame graph updates.
local rgb = Color3.fromRGB
local bg, panelColor, lineColor = rgb(21, 23, 28), rgb(35, 39, 47), rgb(52, 58, 68)
local ink, secondary, muted = rgb(244, 246, 250), rgb(196, 203, 216), rgb(159, 171, 190)
local blue, warm, good = rgb(129, 181, 255), rgb(255, 183, 126), rgb(102, 219, 176)
local regular, medium, bold, code = Enum.Font.BuilderSans, Enum.Font.BuilderSansMedium, Enum.Font.BuilderSansBold, Enum.Font.Code

local function box(item: GuiObject, x: number, y: number, w: number, h: number, left: number?, width: number?)
	item.Position = UDim2.new(left or 0, x, 0, y)
	item.Size = UDim2.new(width or 0, w, 0, h)
end

local function round(item: GuiObject, radius: number)
	local corner = Instance.new("UICorner")
	corner.CornerRadius = UDim.new(0, radius)
	corner.Parent = item
end

local function block(parent: Instance, name: string, y: number, h: number, color: Color3)
	local item = Instance.new("Frame")
	item.Name = name
	box(item, 0, y, 0, h, 0, 1)
	item.BorderSizePixel = 0
	item.BackgroundColor3 = color
	item.Parent = parent
	return item
end

local function label(parent: Instance, name: string, y: number, h: number, text: string, size: number, color: Color3, font: typeof(Enum.Font.Code)?)
	local item = Instance.new("TextLabel")
	item.Name = name
	box(item, 0, y, 0, h, 0, 1)
	item.BackgroundTransparency = 1
	item.TextXAlignment = Enum.TextXAlignment.Left
	item.TextYAlignment = Enum.TextYAlignment.Center
	item.Font = font or regular
	item.TextSize = size
	item.TextColor3 = color
	item.TextWrapped = true
	item.Text = text
	item.Parent = parent
	return item
end

local function button(parent: Instance, name: string, y: number, title: string, color: Color3, text: Color3)
	local item = Instance.new("TextButton")
	item.Name = name
	box(item, 0, y, 0, 34, 0, 1)
	item.BackgroundColor3 = color
	item.TextColor3 = text
	item.Font = bold
	item.TextSize = 14
	item.Text = title
	round(item, 6)
	item.Parent = parent
	return item
end

local function field(parent: Instance, name: string, y: number, empty: string)
	local item = Instance.new("TextBox")
	item.Name = name
	box(item, 0, y, 0, 34, 0, 1)
	item.BackgroundColor3 = panelColor
	item.TextColor3 = ink
	item.PlaceholderColor3 = muted
	item.PlaceholderText = empty
	item.ClearTextOnFocus = false
	item.TextXAlignment = Enum.TextXAlignment.Left
	item.Font = code
	item.TextSize = 14
	item.Text = ""
	round(item, 5)
	item.Parent = parent
	return item
end

local scroll = Instance.new("ScrollingFrame")
scroll.Name = "Playtest"
scroll.Size = UDim2.new(1, 0, 1, 0)
scroll.BackgroundColor3 = bg
scroll.BorderSizePixel = 0
scroll.ScrollBarThickness = 4
scroll.ScrollBarImageColor3 = muted
scroll.ScrollingDirection = Enum.ScrollingDirection.Y
scroll.Parent = widget
local body = block(scroll, "Content", 0, 0, bg)
local header = block(body, "Header", 0, 49, bg)
block(header, "Rule", 48, 1, lineColor)
-- A simple folded chevron, drawn locally.
for i, x in ipairs({4, 11, 18}) do
	local mark = block(header, "Mark", 0, 0, if i == 3 then warm else blue)
	box(mark, x, if i == 3 then 23 else 15, 5, if i == 3 then 11 else 19)
	mark.Rotation = if i == 1 then 24 else -24
	round(mark, 1)
end
local wordmark = label(header, "Brand", 0, 48, "Arbiter", 18, ink, bold)
box(wordmark, 33, 0, 90, 48)
local localTag = label(header, "Mode", 0, 48, "Local session", 13, muted, medium)
box(localTag, -244, 0, 151, 48, 1)
localTag.TextXAlignment = Enum.TextXAlignment.Right

local aiButton = button(header, "AskAI", 8, "Ask AI", panelColor, blue)
box(aiButton, -80, 8, 80, 32, 1)

local rail = block(body, "Session", 0, 0, bg)
local dividingLine = block(body, "Rule", 0, 0, lineColor)
local guide = block(rail, "Guide", 0, 130, bg)
-- A stopwatch, never sample data. The hands stay still during recording.
local dial = block(guide, "Stopwatch", 0, 0, lineColor)
box(dial, -41, 40, 82, 82, 0.5)
round(dial, 41)
local face = block(dial, "Face", 0, 0, panelColor)
box(face, 2, 2, 78, 78)
round(face, 39)
for i = 0, 23 do
	local major = i % 6 == 0
	local angle = i * 15
	local tick = block(dial, "Tick", 0, 0, if major then secondary else rgb(92, 102, 119))
	local h = if major then 7 else 3
	local distance = 35 - h / 2
	box(tick, 40 + math.sin(math.rad(angle)) * distance, 41 - math.cos(math.rad(angle)) * distance - h / 2, if major then 2 else 1, h)
	tick.Rotation = angle
end
local crown = block(dial, "Crown", 0, 0, blue)
box(crown, 34, -8, 14, 4)
round(crown, 2)
local stem = block(dial, "Stem", 0, 0, blue)
box(stem, 39, -5, 4, 6)
local lap = block(dial, "Lap", 0, 0, secondary)
box(lap, 69, 7, 11, 4)
lap.Rotation = 45
round(lap, 2)
local hand = block(dial, "Hand", 0, 0, blue)
box(hand, 48, 17, 3, 29)
hand.Rotation = 42
round(hand, 2)
local pivot = block(dial, "Pivot", 0, 0, blue)
box(pivot, 37, 37, 8, 8)
round(pivot, 4)

local verdict = label(rail, "Result", 0, 32, "", 21, ink, bold)
local hint = label(rail, "Explanation", 0, 46, "", 14, secondary)
local delta = label(rail, "Difference", 0, 0, "", 31, ink, bold)
delta.TextXAlignment = Enum.TextXAlignment.Left
local controls = block(rail, "Actions", 0, 35, bg)
local profileBtn = button(controls, "Record", 0, "Record playtest", blue, bg)
local optimizeBtn = button(controls, "Optimize", 0, "Optimize", lineColor, ink)
local pinBtn = button(controls, "Save", 0, "Save as Before", blue, bg)

local steps = block(body, "Steps", 0, 196, bg)
local function step(index: number, title: string, description: string)
	local y = (index - 1) * 62
	local number = label(steps, "Index", y, 22, string.format("%02d", index), 14, blue, code)
	box(number, 0, y, 27, 22)
	local heading = label(steps, "Action", y, 22, title, 15, ink, medium)
	box(heading, 32, y, -32, 22, 0, 1)
	local detail = label(steps, "Description", y + 22, 33, description, 13, muted)
	box(detail, 32, y + 22, -32, 33, 0, 1)
	detail.TextYAlignment = Enum.TextYAlignment.Top
end
step(1, "Click Play in Studio", "Then record a short walk or open a menu.")
step(2, "Save as Before", "Keep this result on your device.")
step(3, "Change one thing", "Record the same action again with those settings.")

local results = block(body, "Measurements", 0, 0, bg)
local function metric(side: number, name: string, color: Color3)
	local root = block(rail, name, 0, 65, bg)
	box(root, side * 8, 130, -8, 76, side / 2, 0.5)
	local dot = block(root, "Legend", 0, 0, color)
	box(dot, 0, 7, 8, 8)
	round(dot, 2)
	local caption = label(root, "Legend", 0, 22, name, 14, color, medium)
	box(caption, 14, 0, -14, 22, 0, 1)
	local number = label(root, "Reading", 22, 35, "", 25, ink, bold)
	local info = label(root, "Samples", 57, 17, "", 12, muted)
	return number, info, caption, dot, root
end
local beforeNumber, beforeInfo, beforeLabel, beforeDot, beforeRoot = metric(0, "Before", warm)
local nowNumber, nowInfo, nowLabel, nowDot, nowRoot = metric(1, "After", blue)
local split = block(rail, "Rule", 0, 0, lineColor)
box(split, 0, 134, 1, 67, 0.5)
label(results, "ChartTitle", 0, 26, "When did the game slow down?", 18, ink, bold)
label(results, "How to read", 29, 34, "Taller bars mean longer waits. Try to stay below the dashed line.", 13, muted)
local plot = block(results, "Chart", 0, 0, bg)
local scaleText: {TextLabel} = {}
local grid: {Frame} = {}
for i = 1, 4 do
	grid[i] = block(plot, "Grid", 0, 1, if i == 4 then muted else lineColor)
	local axis = label(results, "Scale", 0, 0, "", 12, muted, code)
	axis.TextXAlignment = Enum.TextXAlignment.Right
	scaleText[i] = axis
end
local function timeline(name: string, color: Color3)
	local bars: {Frame} = {}
	for i = 1, 24 do
		local bar = block(plot, name, 0, 0, color)
		bar.Visible = false
		bars[i] = bar
	end
	return bars
end
local beforeBars = timeline("Before", warm)
local nowBars = timeline("After", blue)
-- A guide line overlays the measured bars at the selected update interval.
local goalLine = block(plot, "Goal line", 0, 2, bg)
goalLine.BackgroundTransparency = 1
for i = 0, 23 do
	local dash = block(goalLine, "Dash", 0, 0, secondary)
	box(dash, 1, 0, -4, 2, i / 24, 1 / 24)
end
local left = label(results, "Start", 0, 0, "Start", 12, muted)
local right = label(results, "End", 0, 0, "End", 12, muted)
right.TextXAlignment = Enum.TextXAlignment.Right
local function stat(y: number)
	local item = label(results, "Measure", y, 27, "", 13, secondary, medium)
	local a = label(results, "Before", y, 27, "", 14, warm, code)
	local b = label(results, "After", y, 27, "", 14, blue, code)
	a.TextXAlignment, b.TextXAlignment = Enum.TextXAlignment.Right, Enum.TextXAlignment.Right
	return {item, a, b}
end
local legend, timing, longest, missed = stat(0), stat(0), stat(0), stat(0)
local slowCount = missed[1]
block(results, "Rule", 257, 1, lineColor)
local goalLabel = label(results, "Guide", 0, 0, "", 13, secondary, medium)
local goalBtn = button(results, "Goal", 0, "", panelColor, ink)
local advice = label(rail, "NextStep", 0, 0, "", 14, secondary)
local privacy = label(rail, "Privacy", 0, 0, "", 12, muted)
local clearBtn = button(rail, "Clear", 0, "Clear Before", bg, secondary)
local footer = block(body, "Options", 0, 0, bg)
block(footer, "Rule", 0, 1, lineColor)
local exportBtn = button(footer, "Export", 7, "Export data", bg, blue)
local exportPanel = block(footer, "Data", 46, 94, bg)
exportPanel.Visible = false
local profileBox = field(exportPanel, "Recording", 2, "No recording yet")
label(exportPanel, "CopyHelp", 41, 48, "Copy the selected JSON before leaving Play. You only need this for the CLI.", 13, muted)
local loadBtn = button(footer, "Work", 0, "Game activity", bg, blue)
loadBtn.Visible = false
local bridgeBtn = button(footer, "Bridge", 0, "Studio bridge", bg, muted)
local bridgePanel = block(footer, "BridgeSettings", 0, 210, bg)
bridgePanel.Visible = false
local statusLabel = label(bridgePanel, "Status", 0, 56, "Pairing allows a separate app to edit scripts. Leave this off during playtests.", 13, secondary)
local tokenBox = field(bridgePanel, "Token", 64, "Session token")
local function settingString(key: string): string
	local ok, value = pcall(function() return plugin:GetSetting(key) end)
	return if ok and type(value) == "string" then value else ""
end
tokenBox.Text = settingString("ArbiterSessionToken")
tokenBox.Size = UDim2.new(1, -88, 0, 34)
local saveBtn = button(bridgePanel, "Pair", 64, "Pair", panelColor, ink)
box(saveBtn, -80, 64, 80, 34, 1)
local traceBtn = button(bridgePanel, "Trace", 110, "Record Phase-1 Playtest Trace", panelColor, ink)
local disclaimer = label(footer, "Scope", 0, 39, "Recording stays on this device and leaves your game unchanged.", 13, muted)

local function layout()
	local wide = scroll.AbsoluteSize.X >= 675
	localTag.Visible = scroll.AbsoluteSize.X >= 450
	local empty = guide.Visible
	local rowY = if empty then 60 else 67
	local rowH = if empty then (if wide then 398 else 342) else 391
	local railW = if wide then 0.415 else 1
	local chartX = if wide then 0.415 else 0
	local inset = if wide then 22 else 0
	box(rail, 0, rowY, -inset, rowH, 0, railW)
	dividingLine.Visible = wide
	box(dividingLine, 0, rowY + 9, 1, rowH - 28, railW)
	local lowerY = if empty then 0 else rowY + rowH
	box(steps, inset + 8, if wide then 155 else rowY + rowH - 42, -inset - 16, 191, chartX, 1 - chartX)
	box(results, inset, if wide then rowY else lowerY, -inset, rowH, chartX, 1 - chartX)
	if empty then
		box(dial, -41, if wide then 69 else 40, 82, 82, 0.5)
		box(verdict, 0, if wide then 165 else 136, 0, 32, 0, 1)
		box(hint, 0, if wide then 202 else 173, 0, 56, 0, 1)
		box(controls, 0, if wide then 274 else 245, 0, 34, 0, 1)
	else
		box(verdict, 0, 0, 0, 30, 0, 1)
		box(delta, 0, 36, 0, 38, 0, 1)
		box(hint, 0, if delta.Visible then 78 else 37, 0, if delta.Visible then 46 else 76, 0, 1)
		box(controls, 0, 225, 0, if pinBtn.Visible then 74 else 34, 0, 1)
		box(advice, 0, if pinBtn.Visible then 310 else 270, 0, 48, 0, 1)
		box(privacy, 0, 317, 0, 35, 0, 1)
		box(clearBtn, 0, 352, 0, 29, 0, 1)
	end
	local plotH = 119
	box(plot, 67, 78, -67, plotH + 1, 0, 1)
	for i = 1, 4 do
		local top = math.round(plotH * (i - 1) / 3)
		box(grid[i], 0, top, 0, 1, 0, 1)
		box(scaleText[i], 0, 69 + top, 63, 18)
	end
	box(left, 67, 201, 45, 19)
	box(right, -45, 201, 45, 19, 1)
	for i, row in ipairs({legend, timing, longest, missed}) do
		local line = 230 + (i - 1) * 27
		box(row[1], 0, line, -154, 27, 0, 1)
		box(row[2], -151, line, 73, 27, 1)
		box(row[3], -73, line, 73, 27, 1)
	end
	box(goalLabel, 0, 347, -106, 32, 0, 1)
	box(goalBtn, -103, 347, 103, 32, 1)
	local bottom = if wide then rowY + rowH else (if empty then rowY + rowH + 155 else lowerY + rowH + 8)
	footer.Position = UDim2.new(0, 0, 0, bottom)
	exportBtn.Visible = not stopProfile and profileBox.Text ~= ""
	local y = 41
	loadBtn.Visible = not stopProfile and loadModule ~= nil and latestLoad ~= nil
	box(exportBtn, 0, 4, -2, 34, 0, 0.31)
	box(loadBtn, 2, 4, -4, 34, 0.31, 0.38)
	box(bridgeBtn, 2, 4, -2, 34, 0.69, 0.31)
	bridgeBtn.TextSize = wide and 14 or 12
	loadBtn.TextSize = wide and 14 or 13
	exportBtn.TextSize = wide and 14 or 13
	if exportPanel.Visible then y += 98 end
	bridgePanel.Position = UDim2.new(0, 0, 0, y)
	if bridgePanel.Visible then y += 157 end
	disclaimer.Visible = wide and not exportBtn.Visible and not loadBtn.Visible
	box(disclaimer, 0, 0, -6, 41, 0, 0.69)
	footer.Size = UDim2.new(1, 0, 0, y)
	box(body, 16, 0, -32, bottom + y, 0, 1)
	scroll.CanvasSize = UDim2.new(0, 0, 0, bottom + y)
end
if scroll.AbsoluteSize then
	scroll:GetPropertyChangedSignal("AbsoluteSize"):Connect(layout)
end
exportBtn.MouseButton1Click:Connect(function()
	if stopProfile or profileBox.Text == "" then return end
	exportPanel.Visible = not exportPanel.Visible
	exportBtn.Text = if exportPanel.Visible then "Hide data" else "Export data"
	layout()
	if exportPanel.Visible then
		profileBox:CaptureFocus()
		profileBox.CursorPosition = #profileBox.Text + 1
		profileBox.SelectionStart = 1
	end
end)
local MIN_FRAMES, MAX_FRAMES = 100, 1200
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
		detail = "Most waits were similar. Check the longest gap for brief spikes."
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
	local ok, snapshot = pcall(function(): { [string]: number }?
		local stats = game:GetService("Stats")
		local values: { [string]: number } = {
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

type Sample = Summary & {context: string, fps: number?}
local BASELINE_SETTING = "ArbiterBeforeV1"

local function numberIn(n: any, low: number, high: number): boolean
	return type(n) == "number" and n >= low and n <= high
end

local function readSaved(): Sample?
	local ok, sample = pcall(function() return plugin:GetSetting(BASELINE_SETTING) end)
	if not ok or type(sample) ~= "table" then return nil end
	if sample.context ~= "client" and sample.context ~= "server" and sample.context ~= "run" then return nil end
	if sample.fps ~= nil and (sample.context ~= "client" or not numberIn(sample.fps, 1 / 600, 1000000)) then return nil end
	if not numberIn(sample.n, MIN_FRAMES, MAX_FRAMES) or sample.n % 1 ~= 0 then return nil end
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

local function duration(ms: number): string
	if ms >= 1000 then return string.format("%.2f s", ms / 1000) end
	if ms < 0.01 then return "<0.01 ms" end
	return string.format("%.2f ms", ms)
end

local function measuredFps(item: Sample?): number?
	if not item or item.context ~= "client" then return nil end
	local value = (item :: any).fps
	if type(value) == "number" and value > 0 and value < math.huge then return math.round(value * 10) / 10 end
	return nil
end

-- Match the values shown by duration(), including when the units change.
local function displayHundredths(ms: number): number
	if ms < 0.01 then return 0 end
	local unit = if ms >= 1000 then 1000 else 1
	local shown = assert(tonumber(string.format("%.2f", ms / unit)))
	return math.round(shown * unit * 100)
end

-- Compare proportions using the original sample counts. Even when the 95th
-- percentiles match, a single longer wait may undermine a frame rate gain.
local function morePauses(a: Summary, b: Summary): boolean
	return a.worst > b.worst
		or a.over * b.n > b.over * a.n
		or a.severe * b.n > b.severe * a.n
end

local function displayRun(sample: Sample?, value: TextLabel, info: TextLabel, bars: {Frame}, ceiling: number, paired: boolean, index: number, fps: boolean)
	local speed = measuredFps(sample)
	value.Text = if sample then (if fps and speed then string.format("%.1f FPS", speed) else duration(sample.p95)) else "—"
	value.TextSize = if #value.Text > 10 then 15 elseif #value.Text > 8 then 20 elseif #value.Text == 8 then 23 else 24
	info.Text = if sample then string.format("%d updates", sample.n) else "No recording"
	for i, bar in ipairs(bars) do
		bar.Visible = sample ~= nil
		if sample then
			local height = math.max(1, math.round(119 * sample.bins[i] / ceiling))
			local pieces = if paired then 2 else 1
			local start = (i - 1 + (if paired then index * 0.5 else 0)) / 24
			box(bar, 1, 119 - height, -2, height, start, 1 / (24 * pieces))
		end
	end
end

local function refresh(message: string?)
	aiButton.Visible = not stopProfile
	-- Only a complete recording replaces the last result. Hide it during a retry.
	local before, after = savedSample, currentSample
	if stopProfile then before, after = nil, nil end
	local sample = after or before
	if before == after then after = nil end
	local both = before ~= nil and after ~= nil
	guide.Visible = sample == nil
	steps.Visible = sample == nil
	results.Visible = sample ~= nil
	pinBtn.Visible = after ~= nil and before == nil and not stopProfile
	clearBtn.Visible = before ~= nil and not stopProfile
	privacy.Visible = sample ~= nil and not pinBtn.Visible
	advice.Visible = sample ~= nil
	beforeRoot.Visible, nowRoot.Visible, split.Visible = sample ~= nil, sample ~= nil, sample ~= nil
	verdict.TextColor3 = ink
	verdict.TextXAlignment = if sample then Enum.TextXAlignment.Left else Enum.TextXAlignment.Center
	hint.TextXAlignment = verdict.TextXAlignment
	hint.TextColor3 = secondary
	nowLabel.Text = if both then "After" else "This run"
	beforeLabel.Text = "Before"
	beforeDot.BackgroundColor3 = if before then warm else lineColor
	nowDot.BackgroundColor3 = if after then blue else lineColor
	beforeLabel.TextColor3 = if before then warm else muted
	nowLabel.TextColor3 = if after then blue else muted
	localTag.Text = if not sample then "On this device" elseif sample.context == "client" then "Player view" elseif sample.context == "server" then "Server view" else "Run mode"
	profileBtn.Text = if sample then "Record again" else "Record playtest"
	profileBtn.BackgroundColor3 = if pinBtn.Visible then panelColor else blue
	profileBtn.TextColor3 = if pinBtn.Visible then ink else bg
	optimizeBtn.Visible = optimizationRule ~= nil and not stopProfile
	local row = if pinBtn.Visible then 42 else 0
	box(profileBtn, 0, row, if optimizeBtn.Visible then -4 else 0, 34, 0, if optimizeBtn.Visible then 0.56 else 1)
	box(optimizeBtn, 4, row, -4, 34, 0.56, 0.44)
	delta.Visible = false
	if sample then
		local baselineFps, currentFps = measuredFps(before), measuredFps(after)
		local showFps = if both then (baselineFps ~= nil and currentFps ~= nil) else measuredFps(sample) ~= nil
		local goal = if target60 then 16.67 else 33.34
		local peak = math.max(goal, if before then before.worst else 0, if after then after.worst else 0)
		-- Three even divisions. Keep the selected goal and both runs on one scale.
		local interval = 10 ^ math.floor(math.log10(peak / 3))
		local ceiling = 3 * interval * math.ceil(peak / (3 * interval))
		box(goalLine, 0, 118 - math.round(119 * goal / ceiling), 0, 2, 0, 1)
		for i = 1, 4 do
			scaleText[i].Text = if i == 4 then "0" else duration(ceiling * (4 - i) / 3)
		end
		displayRun(before, beforeNumber, beforeInfo, beforeBars, ceiling, both, 0, showFps)
		displayRun(after, nowNumber, nowInfo, nowBars, ceiling, both, 1, showFps)
		goalLabel.Text = if target60 then "Goal   60 updates/sec" else "Goal   30 updates/sec"
		goalBtn.Text = if target60 then "Set goal to 30" else "Set goal to 60"
		legend[1].Text, legend[2].Text, legend[3].Text = "Update time", "Before", if both then "After" else "This run"
		timing[1].Text = "95% took up to"
		longest[1].Text = "Longest wait"
		slowCount.Text = "Missed goal"
		local function stats(which: number, item: Sample?)
			timing[which].Text = if item then duration(item.p95) else "—"
			longest[which].Text = if item then duration(item.worst) else "—"
			missed[which].Text = if item then string.format("%.1f%%", (if target60 then item.over else item.severe) * 100 / item.n) else "—"
		end
		stats(2, before)
		stats(3, after)
		if before and after then
			local result = compareCaptures(before, after)
			verdict.Text = if result.title == "Same 95% mark" then "Similar timing" else result.title
			hint.Text = if result.title == "Mixed results" then result.detail
				else "95% of updates arrived within " .. duration(after.p95) .. ". Shorter waits can feel smoother."
			delta.Visible = true
			local gap = displayHundredths(after.p95) - displayHundredths(before.p95)
			delta.Text = if gap == 0 then "0.00 ms" else string.format("%+.2f ms", gap / 100)
			delta.TextColor3 = if result.tone == "good" then good elseif result.tone == "bad" then warm else ink
			if gap == 0 and result.tone ~= "neutral" then
				verdict.Text, delta.TextColor3 = "Similar timing", ink
			end
			if baselineFps and currentFps then
				local gain = currentFps - baselineFps
				delta.Text = if gain == 0 then "0.0 FPS" else string.format("%+.1f FPS", gain)
				local mixed = result.title == "Mixed results"
					or (gain > 0 and (gap > 0 or morePauses(after, before)))
					or (gain < 0 and (gap < 0 or morePauses(before, after)))
				verdict.Text = if mixed then "Mixed results" elseif gain > 0 then "Higher frame rate" elseif gain < 0 then "Lower frame rate" else "Similar frame rate"
				delta.TextColor3 = if mixed or gain == 0 then ink elseif gain > 0 then good else warm
				hint.Text = if mixed and gain > 0 then "More frames per second, but some updates took longer."
					elseif mixed and gain < 0 then "Fewer frames per second, but some waits improved."
					elseif mixed then "Some waits improved and others got worse. Check the tallest bars."
					elseif gain > 0 then "More frames per second can make movement look smoother."
					elseif gain < 0 then "Fewer frames per second can make movement look less smooth."
					else "Look at the longest waits to check for occasional stutters."
			end
			delta.TextSize = if #delta.Text > 11 then 23 else 31
			advice.Text = "Repeat the test. Keep the edit only if it helps and everything still looks and plays the same."
		else
			verdict.Text = if before then "Before saved" else "Playtest recorded"
			hint.Text = if before then "Make one change, then repeat the same action on this device."
				else "Save this run to see what changes after your next edit."
			advice.Text = if showFps then "FPS means frames per second. Higher values can make motion look smoother."
				else "95 of 100 updates took this long or less. Shorter waits are better."
		end
		privacy.Text = if before then "Clear Before when switching games."
			else "Only timing data is saved on this device."
	else
		verdict.Text = "Did the change help?"
		hint.Text = "Try the same action twice. Did it look smoother? Did the game pause less?"
	end
	if stopProfile then
		verdict.Text = "Recording…"
		profileBtn.Text = "Cancel"
		profileBtn.BackgroundColor3 = warm
		hint.Text = "Keep playing until Stop and review appears."
	elseif message then
		hint.Text = message
		hint.TextColor3 = warm
	end
	layout()
end

goalBtn.MouseButton1Click:Connect(function()
	if stopProfile then return end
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
		if readBack and (value.fps == nil) == (readBack.fps == nil) then
			for key, expected in pairs(value :: any) do
				if key == "fps" then
					if not readBack.fps or math.abs(readBack.fps - expected) > 1e-6 then ok = false end
				elseif key == "mean" then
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

	local frames: {number} = {}
	local start = snapshotStats()
	-- Use the engine's most recent client render duration. Heartbeat is
	-- only the sampler. Never convert the simulation interval into FPS.
	local stats: Stats? = nil
	if context == "client" then
		local available, service = pcall(function() return game:GetService("Stats") end)
		if available then stats = service end
	end
	local function lastFrame()
		return if stats then stats.FrameTime else nil
	end
	local tracker = loadModule and stats and loadModule.new()
	local renderSum: number? = if stats then 0 else nil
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
		if reason or count < MIN_FRAMES then
			local message = reason or "Recording cancelled."
			refresh(if currentSample then message .. " Last run kept." else message)
			return
		end
		local last = snapshotStats()
		local sample = summarizeCapture(frames)
		local completeSample = sample :: Sample
		completeSample.context = context
		if renderSum and renderSum > 0 then
			completeSample.fps = count * 1000000 / renderSum
		end
		latestLoad = tracker and tracker:finish()
		currentSample = completeSample
		local ok, complete = pcall(function()
			local json = HttpService:JSONEncode({
				schema = "arbiter.heartbeat.v1",
				context = context,
				frames_us = frames,
				render_sum_us = renderSum,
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

	exportPanel.Visible = false
	exportBtn.Text = "Export data"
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
		if tracker and count % 30 == 0 then tracker:sample(stats) end
		if renderSum then
			local ok, dtRender = pcall(lastFrame)
			if ok and type(dtRender) == "number" and dtRender >= 0.000001 and dtRender <= 600 then
				renderSum += math.round(dtRender * 1000000)
			else
				-- One unavailable sample invalidates the rate for this run.
				renderSum = nil
			end
		end
		if count == MIN_FRAMES then
			profileBtn.Text = "Stop and review"
			hint.Text = "Finish your action, then stop. Recording ends automatically at 1,200 updates."
		end
		if count == MAX_FRAMES then finish(nil) end
	end)
	refresh(nil)
end)

-- Keep these spot checks out of saved settings and shared questions.
local function attachLoad()
	local panel = Instance.new("ScrollingFrame")
	panel.Name = "Activity"
	panel.BackgroundColor3 = bg
	panel.BorderSizePixel = 0
	panel.ScrollBarThickness = 4
	panel.Size = UDim2.new(1, 0, 1, 0)
	panel.ScrollingDirection = Enum.ScrollingDirection.Y
	panel.Visible = false
	panel.Parent = widget
	local content = block(panel, "Details", 0, 640, bg)
	box(content, 20, 0, -40, 640, 0, 1)
	local back = button(content, "ActivityBack", 13, "Back", panelColor, ink)
	box(back, -74, 13, 74, 32, 1)
	local name = label(content, "Title", 10, 40, "Game activity", 21, ink, bold)
	box(name, 0, 10, -76, 40, 0, 1)
	local info = label(content, "Intro", 55, 60, "Your latest recording • A drawing request asks the device to draw part of the picture. More requests can mean more work, even if the frame rate stays the same.", 14, secondary)
	local readings = label(content, "Readings", 130, 260, "", 16, ink, medium)
	readings.TextYAlignment = Enum.TextYAlignment.Top
	readings.LineHeight = 1.3
	local function resize()
		local wide = panel.AbsoluteSize.X >= 625
		box(info, 0, 55, 0, wide and 60 or 122, 0, 1)
		box(readings, 0, wide and 135 or 197, 0, wide and 350 or 510, 0, 1)
		panel.CanvasSize = UDim2.new(0, 0, 0, wide and 490 or 710)
	end
	panel:GetPropertyChangedSignal("AbsoluteSize"):Connect(resize)
	loadBtn.MouseButton1Click:Connect(function()
		if not latestLoad or stopProfile then return end
		readings.Text = loadModule.explain(latestLoad)
		scroll.Visible, panel.Visible = false, true
		resize()
	end)
	back.MouseButton1Click:Connect(function() panel.Visible, scroll.Visible = false, true end)
end
if loadModule then attachLoad() end

-- Only the question on screen can leave through the advice endpoint.
local function attachAdvice()
	local page = Instance.new("ScrollingFrame")
	page.Name = "Advice"
	page.Size = UDim2.new(1, 0, 1, 0)
	page.BackgroundColor3 = bg
	page.BorderSizePixel = 0
	page.ScrollBarThickness = 4
	page.ScrollBarImageColor3 = muted
	page.ScrollingDirection = Enum.ScrollingDirection.Y
	page.Visible = false
	page.Parent = widget
	local pane = block(page, "AdvicePanel", 0, 0, bg)
	local title = label(pane, "Title", 12, 36, "Ask AI", 21, ink, bold)
	box(title, 0, 12, -80, 36, 0, 1)
	local back = button(pane, "Return", 14, "Back", panelColor, ink)
	box(back, -74, 14, 74, 32, 1)
	local help = label(pane, "Help", 46, 44, "Copy this question into any AI chat, or connect your own AI below. No code, names or keys are included.", 14, secondary)
	local question = field(pane, "Question", 94, "")
	question.MultiLine, question.TextWrapped, question.TextEditable = true, true, false
	question.Font = regular
	local selectText = button(pane, "SelectQuestion", 170, "Select question", panelColor, ink)
	local hint = label(pane, "Copy", 0, 38, "Then press Ctrl+C or Cmd+C to copy.", 13, muted)
	local how = label(pane, "Setup", 0, 42, "", 14, secondary)
	local access = field(pane, "Code", 0, "Paste your ARB- code")
	local connect = button(pane, "ConnectAI", 0, "Connect", panelColor, ink)
	local send = button(pane, "SendAI", 0, "Send question", blue, bg)
	local status = label(pane, "Progress", 0, 50, "", 14, warm)
	local answer = label(pane, "Answer", 0, 128, "", 15, ink)
	answer.TextYAlignment = Enum.TextYAlignment.Top
	local origin: ScrollingFrame? = nil
	local ticket = 0
	local busy = false
	local provider, session, original = "", "", ""
	local function arrange()
		local w = math.max(280, page.AbsoluteSize.X - 40)
		local wide = w >= 550
		box(pane, 20, 0, -40, 1800, 0, 1)
		local y = 52
		local function row(obj: GuiObject, height: number)
			box(obj, 0, y, 0, height, 0, 1)
			y += height + 8
		end
		row(help, wide and 36 or 68)
		local rows = math.ceil(#question.Text / math.floor(w / 8.5))
		row(question, math.max(70, 23 * (rows + 1)))
		box(selectText, 0, y, 135, 32)
		local copyH = wide and 34 or 50
		box(hint, 146, y, -146, copyH, 0, 1)
		y += copyH + 8
		local paired = session ~= ""
		send.Text = provider == "MCP" and "Share question" or "Send question"
		access.Visible, send.Visible = not paired, paired and not busy
		connect.Text = paired and "Disconnect" or "Connect"
		how.Text = provider == "MCP" and "Connected to your AI app. Share the question, then ask Claude or Antigravity to read it."
			or paired and ("Connected to " .. provider .. ". Only Send shares the question above. Your provider may charge you.")
			or "Use the Arbiter AI helper, or ask Claude or Antigravity to pair Arbiter. Paste the ARB- code here. Never paste an API key."
		row(how, wide and 46 or 85)
		box(access, 0, y, -116, 35, 0, 1)
		box(send, 0, y, -116, 35, 0, 1)
		box(connect, -108, y, 108, 35, 1)
		y += 43
		status.Visible = status.Text ~= ""
		if status.Visible then row(status, wide and 40 or 72) end
		answer.Visible = answer.Text ~= ""
		if answer.Visible then
			row(answer, 24 * (2 + math.ceil(#answer.Text / math.floor(w / 10))))
		end
		page.CanvasSize = UDim2.new(0, 0, 0, y + 8)
	end
	page:GetPropertyChangedSignal("AbsoluteSize"):Connect(arrange)
	local function close()
		ticket += 1
		busy = false
		access.Text, answer.Text, status.Text, question.Text, original = "", "", "", "", ""
		page.Visible = false
		if origin then origin.Visible = true end
		origin = nil
	end
	local function describe(name: string, sample: Sample): string
		local rate = sample.fps and string.format(" %.1f sampled FPS.", sample.fps) or " FPS unavailable."
		return string.format(" %s (%s, %d updates).%s 95%% within %.2f ms. Longest wait %.2f ms.",
			name, sample.context, sample.n, rate, sample.p95, sample.worst)
	end
	local function open(parent: ScrollingFrame, topic: string?)
		if stopProfile or not widget.Enabled or page.Visible then return end
		local text = "Roblox playtest."
		if topic then
			text ..= " Possible change to test. " .. topic
		else
			if savedSample then text ..= describe("Before", savedSample) end
			if currentSample and currentSample ~= savedSample then
				text ..= describe(savedSample and "After" or "This run", currentSample)
			end
		end
		text ..= " Explain what this means and one way to test for smoother play without changing how the game looks or behaves."
		original, question.Text = text, text
		origin = parent
		parent.Visible, page.Visible = false, true
		arrange()
	end
	local function request(pair: boolean)
		if busy or not page.Visible or not widget.Enabled or not RunService:IsStudio() or stopProfile then return end
		if not pair and (session == "" or question.Text ~= original) then return end
		local token: string = if pair then tostring(access.Text) else session
		if #token ~= 36 or not string.match(token, "^ARB%-%x+$") then
			access.Text = ""
			status.Text = "Paste the ARB- code. Keep your API key out of Studio."
			arrange()
			return
		end
		ticket += 1
		local seq = ticket
		busy = true
		access.Text, answer.Text = "", ""
		status.Text = pair and "Checking the local connection…" or "Waiting for your AI…"
		arrange()
		local ok, res, data = pcall(function()
			local response = HttpService:RequestAsync({
				Url = "http://127.0.0.1:49123/" .. (pair and "connect" or "advice"),
				Method = "POST", Headers = httpHeaders({["Content-Type"]="application/json", ["X-Arbiter-Code"]=token}),
				Body = pair and "{}" or HttpService:JSONEncode({question=original}),
			})
			local body = response.Body or ""
			if #body > 12000 then error("Large answer") end
			return response, HttpService:JSONDecode(body)
		end)
		if seq ~= ticket then return end
		busy = false
		if not page.Visible or not widget.Enabled then return end
		if not ok or type(data) ~= "table" then
			status.Text = "Open the helper and allow local HTTP in Studio. You can still copy the question."
		elseif res.StatusCode == 403 or res.StatusCode == 410 or res.StatusCode == 429 then
			session, provider = "", ""
			status.Text = "This code is invalid, expired or out of questions. Start a new session in the app."
		elseif res.Success and pair and (data.provider == "OpenAI" or data.provider == "Ollama" or data.provider == "Claude" or data.provider == "MCP") then
			provider, session = data.provider, token
			status.Text = "Ready. No question has been sent yet."
		elseif res.Success and not pair and type(data.answer) == "string" and #data.answer <= 4800 then
			status.Text = provider == "MCP" and "Question shared. Continue in your AI app." or "AI advice can be wrong. Check it in a saved copy before making changes."
			answer.Text = (string.gsub(tostring(data.answer), "%s+", " "))
		else
			status.Text = "No answer. Check the model name, provider access and account limits."
		end
		arrange()
	end
	selectText.MouseButton1Click:Connect(function()
		question:CaptureFocus()
		question.CursorPosition = #question.Text + 1
		question.SelectionStart = 1
	end)
	connect.MouseButton1Click:Connect(function()
		if session == "" then
			request(true)
			return
		end
		ticket += 1
		busy, session, provider, answer.Text = false, "", "", ""
		status.Text = "Disconnected. End the session in the app to invalidate the code."
		arrange()
	end)
	send.MouseButton1Click:Connect(function() request(false) end)
	back.MouseButton1Click:Connect(close)
	aiButton.MouseButton1Click:Connect(function() open(scroll, nil) end)
	return open, function()
		session, provider = "", ""
		if page.Visible then close() end
	end
end
local _openAdvisor, resetAdvisor = attachAdvice()

widget:GetPropertyChangedSignal("Enabled"):Connect(function()
	if not widget.Enabled then resetAdvisor() end
	scanBtn:SetActive(widget.Enabled)
	if not widget.Enabled and stopProfile then
		stopProfile("The window closed. Recording cancelled.")
	end
end)

-- A remembered token alone never starts a network session.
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

local harnessNonces = loadHarnessNonces()
-- Harnesses installed by an older plugin all carry this one nonce. It is accepted
-- until every slot has been reinstalled with a fresh nonce.
local legacyNonce = loadLegacyNonce()
-- Each harness prints its result line once per run. Forwarding only the first
-- line per nonce stops another script that saw that line from replaying it with
-- made-up results.
local forwardedNonces: { [string]: boolean } = {}
local polling = false
-- "ok" once the host has answered with the current token; the status shows
-- [CONNECTED] again after an [OFFLINE] or [AUTH] answer.
local linkState = "unknown"
local generation = 0
local function stopPolling()
	generation += 1
	polling = false
end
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
				local conn: RBXScriptConnection = desc.OnServerEvent:Connect(function(_player: Player, ...: any)
					pushTraceEvent("remote_event", desc:GetFullName(), desc.Name, { ... })
				end)
				table.insert(traceConns, conn)
			end
		end
	end

	for _, desc in ipairs(workspace:GetDescendants()) do
		if desc:IsA("ClickDetector") then
			local conn: RBXScriptConnection = desc.MouseClick:Connect(function(_player: Player)
				pushTraceEvent("click_detector", desc:GetFullName(), desc.Name, {})
			end)
			table.insert(traceConns, conn)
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
			Headers = httpHeaders({
				["Content-Type"] = "application/json",
				["Authorization"] = "Bearer " .. activeToken,
			}),
			Body = HttpService:JSONEncode(payload),
		})
	end)
	if ok and resp.Success then
		statusLabel.Text = " [OK] Uploaded " .. tostring(#traceEvents) .. " trace events to Arbiter!"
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
					.. " is a file path. Send the patch's studio_path, or apply it on disk with `arbiter patch --apply`."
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

local function pollOnce(sessionToken: string, session: number)
	if not RunService:IsEdit() or sessionToken == "" then
		return
	end
	local ok, resp = pcall(function()
		return HttpService:RequestAsync({
			Url = LOOPBACK_BASE .. "/api/studio/next-command",
			Method = "GET",
			Headers = httpHeaders({
				["Authorization"] = "Bearer " .. sessionToken,
			}),
		})
	end)
	-- A pending bridge request may outlive pairing or a Studio mode change.
	if session ~= generation or not polling or activeToken ~= sessionToken
		or not widget.Enabled or stopProfile or not RunService:IsEdit() then return end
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
	linkState = "unknown"
	pcall(function() plugin:SetSetting("ArbiterSessionToken", activeToken) end)
	if activeToken == "" then
		statusLabel.Text = " Disconnected. Pairing allows a separate app to edit scripts."
	else
		statusLabel.Text = " [PAIRED] Listening on 127.0.0.1:49122..."
		ensurePollLoop()
	end
end)

-- The widget also reopens without the toolbar button (Studio's own window menu,
-- or a restored layout). Resume polling then, but only for a token paired in
-- this Studio session: a remembered token alone never starts a network session.
widget:GetPropertyChangedSignal("Enabled"):Connect(function()
	if widget.Enabled and activeToken ~= "" then
		linkState = "unknown"
		ensurePollLoop()
	end
end)

bridgeBtn.MouseButton1Click:Connect(function()
	bridgePanel.Visible = not bridgePanel.Visible
	bridgeBtn.Text = if bridgePanel.Visible then "Close bridge" else "Studio bridge"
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
	-- A playtest runs a fresh copy of the plugin, which has not been paired. It
	-- forwards with the token remembered in edit mode, and only lines carrying a
	-- nonce that a paired edit session installed; it never polls for commands.
	local token = activeToken
	if token == "" and not RunService:IsEdit() then
		token = settingString("ArbiterSessionToken")
	end
	if token == "" then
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
			Headers = loopbackHeaders(token, true),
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
	resetAdvisor()
	if stopProfile then stopProfile(" Unloading") end
	stopPolling()
	recordingTrace = false
	clearTraceConns()
	logConn:Disconnect()
end)
