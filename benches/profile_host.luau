-- Single-subscriber mock. This exercises the plugin's real event handlers,
-- without claiming to simulate Studio timing, Stats, UI, or JSONEncode.
local function signal()
	local event = {}
	function event:Connect(fn)
		assert(not event.callback, "unexpected duplicate connection")
		event.callback = fn
		return { Disconnect = function() event.callback = nil end }
	end
	function event:fire(...)
		if event.callback then event.callback(...) end
	end
	return event
end

local state = signal()
local run = {studio = true, running = true, context = "client", Heartbeat = signal()}
function run:IsStudio() return self.studio end
function run:IsRunning() return self.running end
function run:IsClient() return self.context == "client" end
function run:IsServer() return self.context ~= "client" end
function run:IsRunMode() return self.context == "run" end
function run:GetPropertyChangedSignal(name)
	assert(name == "RunState")
	return state
end

local metrics = {InstanceCount = 100, DataReceiveKbps = 1.25, DataSendKbps = 2.5}
function metrics:GetTotalMemoryUsageMb() return 512 end
local json = {}
local function encode(value)
	if type(value) == "string" then return string.format("%q", value) end
	if type(value) == "number" then return tostring(value) end
	local parts = {}
	if #value > 0 then
		for _, item in ipairs(value) do table.insert(parts, encode(item)) end
		return "[" .. table.concat(parts, ",") .. "]"
	end
	for key, item in pairs(value) do table.insert(parts, encode(key) .. ":" .. encode(item)) end
	return "{" .. table.concat(parts, ",") .. "}"
end
function json:JSONEncode(value) return encode(value) end
local requests = 0
function json:RequestAsync()
	requests += 1
	error("unexpected HTTP during local capture")
end

local services = {
	RunService = run,
	Stats = metrics,
	HttpService = json,
	LogService = {MessageOut = signal()},
}
local game = {GetService = function(_, name) return services[name] end}
local enabledChanged = signal()
local panel = { Enabled = true }
function panel:GetPropertyChangedSignal(name)
	assert(name == "Enabled")
	return enabledChanged
end
local toolbarButton = {Click = signal(), ClickableWhenViewportHidden = true}
function toolbarButton:SetActive(active) self.active = active end
local toolbarMock = {CreateButton = function() return toolbarButton end}
local setting, writeCount, failWrite = nil, 0, false
local ignoreWrite, failRead, missingRead = false, false, false
local function copy(value)
	if type(value) ~= "table" then return value end
	local result = {}
	-- Plugin settings persist arrays as maps with string keys.
	for k, v in pairs(value) do result[tostring(k)] = copy(v) end
	return result
end
local plugin = {
	Unloading = signal(),
	CreateToolbar = function() return toolbarMock end,
	CreateDockWidgetPluginGui = function() return panel end,
	CreateDockWidgetPluginGuiAsync = function() return panel end,
	GetSetting = function(_, key)
		if failRead then error("simulated unavailable settings") end
		if missingRead then return nil end
		if key == "ArbiterSessionToken" then return "mock-token" end
		if key == "ArbiterRedTeamNonce" then return "mock-nonce" end
		if key == "ArbiterBeforeV1" then return copy(setting) end
		return nil
	end,
	SetSetting = function(_, key, value)
		writeCount += 1
		assert(key == "ArbiterBeforeV1")
		if failWrite then error("simulated settings write failure") end
		if ignoreWrite then return end
		setting = copy(value)
	end,
}
local Instance = {new = function(class, parent)
	return {
		ClassName = class, Parent = parent, Visible = true,
		MouseButton1Click = signal(),
		CaptureFocus = function(self) self.focused = true end,
	}
end}
local Enum = {
	InitialDockState = {Right = "Right"},
	TextXAlignment = {Left = "Left", Center = "Center", Right = "Right"},
	TextYAlignment = {Top = "Top", Center = "Center", Bottom = "Bottom"},
	Font = {BuilderSans = "BuilderSans", BuilderSansBold = "BuilderSansBold",
		BuilderSansMedium = "BuilderSansMedium", Code = "Code"},
	ScrollingDirection = {Y = "Y"}, TextTruncate = {AtEnd = "AtEnd"},
}
local Color3 = { fromRGB = function(r, g, b) return {R = r / 255, G = g / 255, B = b / 255} end }
local UDim = { new = function(scale, offset) return {Scale = scale, Offset = offset} end }
local UDim2 = { new = function(x, dx, y, dy) return {X = UDim.new(x, dx), Y = UDim.new(y, dy)} end }
local DockWidgetPluginGuiInfo = { new = function(...) return {...} end }

-- INSERT ACTUAL PLUGIN HERE

-- Exact budget boundaries, nearest ranks, chronological bins and mixed trends.
do
	local frames = table.create(100, 16670)
	local before = summarizeCapture(frames)
	assert(before.n == 100 and before.mean == 16.67 and before.worstIndex == 1)
	assert(before.over == 0 and before.severe == 0 and #before.bins == 24)
	frames[36], frames[60] = 50300, 33340
	for i = 97, 100 do frames[i] = 18500 end
	local after = summarizeCapture(frames)
	assert(after.over == 6 and after.severe == 1 and after.worstIndex == 36)
	assert(after.p50 == 16.67 and after.p95 == 18.5 and after.p99 == 33.34)
	assert(after.bins[9] == 50.3 and after.bins[15] == 33.34 and after.bins[24] == 18.5)
	assert(frames[36] == 50300 and frames[60] == 33340 and before.bins[9] == 16.67)
	assert(compareCaptures(before, after).tone == "bad")
	assert(compareCaptures(after, before).tone == "good")
	assert(compareCaptures(before, after).delta == 1.83)
	assert(compareCaptures(after, after).tone == "neutral")
	local tiny = summarizeCapture(table.create(101, 16671))
	assert(compareCaptures(before, tiny).delta == 0.001)
	assert(compareCaptures(before, tiny).tone == "neutral")
	local spike = table.create(1200, 15000)
	spike[1200] = 600000000
	local mixed = summarizeCapture(spike)
	assert(mixed.bins[24] == 600000 and mixed.worstIndex == 1200)
	assert(compareCaptures(before, mixed).tone == "neutral")
	assert(compareCaptures(mixed, before).tone == "neutral")
end

local function toggle() profileBtn.MouseButton1Click:fire() end
local function idle()
	assert(not run.Heartbeat.callback and not state.callback)
end
local function start()
	toggle()
	assert(run.Heartbeat.callback and state.callback and profileBox.Text == "")
	assert(not exportPanel.Visible)
	run.Heartbeat:fire(0.4) -- setup interval, must be discarded
end
idle()
assert(not savedSample and not currentSample and not exportPanel.Visible and not bridgePanel.Visible)
assert(guide.Visible and not results.Visible)
assert(tokenBox.Text == "mock-token" and activeToken == "" and not polling)
bridgeBtn.MouseButton1Click:fire()
assert(bridgePanel.Visible)
bridgeBtn.MouseButton1Click:fire()
assert(not bridgePanel.Visible)
pinBtn.MouseButton1Click:fire()
assert(writeCount == 0)
activeToken = "mock-token"
toggle()
idle()
activeToken = ""
recordingTrace = true
toggle()
idle()
recordingTrace = false
run.studio = false
toggle()
idle()
run.studio = true
run.running = false
toggle()
idle()
run.running = true

start()
saveBtn.MouseButton1Click:fire()
traceBtn.MouseButton1Click:fire()
assert(run.Heartbeat.callback and not recordingTrace and not polling and activeToken == "")
assert(writeCount == 0 and requests == 0)
toggle() -- too few frames
assert(profileBox.Text == "")
idle()
start()
run.Heartbeat:fire(0/0)
idle()
start()
local oldState, oldHeartbeat = state.callback, run.Heartbeat.callback
state:fire() -- pause or stop
idle()
start()
oldState() -- queued callbacks from a previous recording must be ignored
oldHeartbeat(0)
assert(run.Heartbeat.callback and state.callback)
toolbarButton.Click:fire()
assert(not panel.Enabled)
enabledChanged:fire()
idle()
toolbarButton.Click:fire()
assert(panel.Enabled)
enabledChanged:fire()
assert(toolbarButton.active and activeToken == "" and not polling)

for _, mode in ipairs({"server", "run"}) do
	run.context = mode
	services.Stats = nil
	start()
	for _=1,100 do run.Heartbeat:fire(0.016) end
	toggle()
	idle()
	assert(string.find(profileBox.Text, '"context":"' .. mode .. '"', 1, true))
	assert(not string.find(profileBox.Text, '"start"', 1, true))
end
start()
for _=1,100 do run.Heartbeat:fire(0.016) end
run.context = "client"
toggle()
idle()
assert(profileBox.Text == "")
services.Stats = metrics
metrics.DataSendKbps = 0/0
start()
for _=1,100 do run.Heartbeat:fire(0.016) end
toggle()
idle()
assert(not string.find(profileBox.Text, '"start"', 1, true))
metrics.DataSendKbps = 2.5
local savedEncode = json.JSONEncode
json.JSONEncode = function() error("simulated encoding failure") end
start()
for _=1,100 do run.Heartbeat:fire(0.025) end
toggle()
idle()
assert(profileBox.Text == "" and currentSample.n == 100 and currentSample.over == 100)
json.JSONEncode = savedEncode
start()
metrics.InstanceCount = 113
for i = 1,1200 do
	run.Heartbeat:fire(if i == 300 then 0.04 else 1/60)
end
idle()
assert(currentSample.n == 1200 and currentSample.worstIndex == 300)
assert(currentSample.over == 1 and currentSample.severe == 1)
assert(results.Visible and not guide.Visible and pinBtn.Visible and not clearBtn.Visible)
assert(nowBars[6].Size.Y.Offset > nowBars[5].Size.Y.Offset and not beforeBars[6].Visible)
assert(writeCount == 0 and not savedSample and not setting)
assert(not string.find(profileBox.Text, "mock-", 1, true))
print(profileBox.Text)

-- Measure mock signal dispatch with and without a subscriber. Exclude
-- setup, teardown and encoding from these hot path timings.
local function measure(active)
	local elapsed = 0
	for _=1,200 do
		if active then start() end
		local begin = os.clock()
		for _=1,1199 do run.Heartbeat:fire(1/60) end
		elapsed += os.clock() - begin
		if active then state:fire() end
		idle()
	end
	return elapsed * 1e9 / (200 * 1199)
end
for i=1,22 do
	local first = measure(i % 2 == 0)
	local second = measure(i % 2 ~= 0)
	if i % 2 == 0 then print(second, first) else print(first, second) end
end

-- UI and persistence checks stay outside the timed dispatch loop.
local function record(dt)
	start()
	for _=1,100 do run.Heartbeat:fire(dt) end
	toggle()
	idle()
	assert(currentSample and currentSample.n == 100 and #profileBox.Text > 0)
end
record(0.016)
assert(writeCount == 0 and not savedSample and not setting)
failWrite = true
pinBtn.MouseButton1Click:fire()
assert(writeCount == 1 and not setting and not savedSample)
failWrite = false
pinBtn.MouseButton1Click:fire()
assert(writeCount == 2 and setting and savedSample)
assert(not pinBtn.Visible and clearBtn.Visible and beforeBars[1].Visible and not nowBars[1].Visible)
local before = readSaved()
assert(before and before.n == 100 and before.context == "client" and before.p95 == currentSample.p95)
local allowed = {context=true, n=true, p50=true, p95=true, p99=true, worst=true,
	worstIndex=true, over=true, severe=true, mean=true, bins=true}
for key in pairs(setting) do assert(allowed[key], "unexpected persisted data") end
assert(#before.bins == 24)
local keys = 0
for _ in pairs(setting.bins) do keys += 1 end
assert(keys == 24)
for i = 1, 24 do assert(setting.bins["b" .. i] == before.bins[i]) end
local validSetting = copy(setting)
local pinnedVerdict = verdict.Text
exportBtn.MouseButton1Click:fire()
assert(exportPanel.Visible and profileBox.focused)
assert(profileBox.CursorPosition == #profileBox.Text + 1 and profileBox.SelectionStart == 1)
start()
state:fire()
idle()
assert(writeCount == 2 and setting.p95 == before.p95)
record(0.023)
assert(verdict.Text ~= pinnedVerdict and currentSample.p95 > before.p95)
assert(nowBars[1].Visible and beforeBars[1].Visible and nowBars[1].Size.Y.Offset > beforeBars[1].Size.Y.Offset)
assert(writeCount == 2 and savedSample.p95 == before.p95)
assert(string.find(slowCount.Text, "Over 33.34 ms", 1, true))
assert(not string.find(slowCount.Text, "100.0%", 1, true))
goalBtn.MouseButton1Click:fire()
assert(string.find(slowCount.Text, "Over 16.67 ms", 1, true))
assert(string.find(slowCount.Text, "100.0%", 1, true))
goalBtn.MouseButton1Click:fire()
assert(string.find(slowCount.Text, "Over 33.34 ms", 1, true))
run.context = "server"
toggle()
idle()
assert(writeCount == 2 and savedSample.context == "client")
failWrite = true
clearBtn.MouseButton1Click:fire()
assert(writeCount == 3 and savedSample and setting)
failWrite = false
ignoreWrite = true
clearBtn.MouseButton1Click:fire()
assert(writeCount == 4 and savedSample and setting)
failRead = true
clearBtn.MouseButton1Click:fire()
assert(writeCount == 5 and savedSample and setting)
failRead, missingRead = false, true
clearBtn.MouseButton1Click:fire()
assert(writeCount == 6 and savedSample and setting)
missingRead, ignoreWrite = false, false
clearBtn.MouseButton1Click:fire()
assert(writeCount == 7 and not savedSample and not readSaved() and setting == false)
record(0.016)
assert(currentSample.context == "server" and writeCount == 7)
for _, invalid in ipairs({"old", {}, {context = "client", n = 1200}}) do
	setting = invalid
	assert(not readSaved())
end
for key, value in pairs({context = "invalid", n = 0, p95 = 0/0, bins = {}}) do
	setting = copy(validSetting)
	setting[key] = value
	assert(not readSaved(), "invalid saved " .. key)
end
setting = copy(validSetting)
setting.bins.b24 = -1
assert(not readSaved())
setting = nil
start()
plugin.Unloading:fire()
idle()
assert(requests == 0 and writeCount == 7)

-- An Edit-mode bridge request can return after the user has disconnected or
-- entered Play. Ignore stale replies before even trying to decode a command.
do
	local edit = true
	function run:IsEdit() return edit end
	local decoded = 0
	function json:JSONDecode()
		decoded += 1
		return {}
	end
	for _, why in ipairs({"unpair", "playing", "hidden", "reconnect", "current"}) do
		edit, polling, panel.Enabled, activeToken = true, true, true, "fixture"
		function json:RequestAsync()
			if why == "unpair" then activeToken = "" end
			if why == "playing" then edit = false end
			if why == "hidden" then panel.Enabled = false end
			if why == "reconnect" then
				stopPolling()
				polling = true
			end
			return {Success = true, StatusCode = 200, Body = "{}"}
		end
		pollOnce("fixture", generation)
		assert(decoded == (if why == "current" then 1 else 0))
		stopPolling()
	end
end
