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
local created = {}
local Instance = {new = function(class, parent)
	local obj = {
		AbsoluteSize = {X=780,Y=500}, GetPropertyChangedSignal = function() return signal() end,
		ClassName = class, Parent = parent, Visible = true,
		MouseButton1Click = signal(),
		CaptureFocus = function(self) self.focused = true end,
	}
	table.insert(created, obj)
	return obj
end}
local Enum = {
	RunContext = {Client="Client"}, FinishRecordingOperation = {Commit="Commit", Cancel="Cancel"},
	InitialDockState = {Float = "Float", Right = "Right"},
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

do
	-- Intentional test-only inputs to verify the presentation logic.
	local priorBefore, priorAfter = savedSample, currentSample
	local function sampleForUI(interval: number, fps: number?, outlier: number?, n: number?)
		local waits = table.create(n or 100, interval)
		if outlier then waits[1] = outlier end
		local sample = summarizeCapture(waits) :: Sample
		sample.context, sample.fps = "client", fps
		return sample
	end
	local function checkUI(a: Sample, b: Sample, heading: string, diff: string)
		savedSample, currentSample = a, b
		refresh(nil)
		assert(verdict.Text == heading, "Expected "..heading.." got "..verdict.Text)
		assert(delta.Text == diff, "Expected "..diff.." got "..delta.Text)
	end
	local even = sampleForUI(16000, 55.04)
	local hitch = sampleForUI(16000, 56.16, 50000)
	checkUI(even, hitch, "Mixed results", "+1.2 FPS")
	assert(beforeNumber.Text == "55.0 FPS" and nowNumber.Text == "56.2 FPS")
	checkUI(hitch, even, "Mixed results", "-1.2 FPS")
	-- Same worst gap, different fraction crossing the threshold.
	checkUI(sampleForUI(16000, 53, 50000, 200), hitch, "Mixed results", "+3.2 FPS")
	checkUI(hitch, sampleForUI(16000, 53, 50000, 200), "Mixed results", "-3.2 FPS")
	checkUI(sampleForUI(16000, 53, 23000, 200), sampleForUI(16000, 58, 23000, 100), "Mixed results", "+5.0 FPS")
	checkUI(even, sampleForUI(16000, 60), "Higher frame rate", "+5.0 FPS")
	checkUI(even, sampleForUI(16000, 55.01), "Similar frame rate", "0.0 FPS")
	checkUI(sampleForUI(16001, nil), sampleForUI(16000, nil), "Similar timing", "0.00 ms")
	checkUI(sampleForUI(16000, nil), sampleForUI(16000, nil), "Similar timing", "0.00 ms")
	checkUI(sampleForUI(16123, nil), sampleForUI(16000, 55), "Shorter waits", "-0.12 ms")
	checkUI(sampleForUI(1000000, nil), sampleForUI(1036000, nil), "Longer waits", "+40.00 ms")
	savedSample, currentSample = priorBefore, priorAfter
	refresh(nil)
end

local function toggle() profileBtn.MouseButton1Click:fire() end
local function idle()
	assert(not run.Heartbeat.callback and not state.callback)
end
local function start()
	toggle()
	assert(run.Heartbeat.callback and state.callback and not exportBtn.Visible)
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
local lastRun = profileBox.Text
start()
for _=1,100 do run.Heartbeat:fire(0.016) end
run.context = "client"
toggle()
idle()
assert(exportBtn.Visible and profileBox.Text == lastRun)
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
assert(not currentSample.fps)
metrics.FrameTime = 0.020
start()
for _=1,99 do run.Heartbeat:fire(0.016) end
metrics.FrameTime = 0/0
run.Heartbeat:fire(0.016)
toggle()
idle()
assert(not currentSample.fps and not string.find(profileBox.Text, "render_sum_us", 1, true))
metrics.FrameTime = 0.020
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
assert(currentSample.fps == 50 and nowNumber.Text == "50.0 FPS")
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
assert(before.fps == 50 and setting.fps == 50)
local allowed = {fps=true, context=true, n=true, p50=true, p95=true, p99=true, worst=true,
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
metrics.FrameTime = 0.016
record(0.016)
assert(delta.Text == "+12.5 FPS" and beforeNumber.Text == "50.0 FPS" and nowNumber.Text == "62.5 FPS")
-- A retry must not destroy the last complete comparison or its export.
local completeExport = profileBox.Text
for _, interrupt in ipairs({"cancel", "pause", "invalid"}) do
	start()
	assert(not results.Visible and not delta.Visible and not aiButton.Visible)
	for _ = 1, 99 do run.Heartbeat:fire(0.023) end
	assert(profileBtn.Text == "Cancel")
	if interrupt == "cancel" then
		toggle()
	elseif interrupt == "invalid" then
		run.Heartbeat:fire(0/0)
	else
		run.Heartbeat:fire(0.023)
		assert(profileBtn.Text == "Stop and review")
		state:fire()
	end
	idle()
	assert(delta.Visible and delta.Text == "+12.5 FPS")
	assert(exportBtn.Visible and profileBox.Text == completeExport)
	assert(hint.Text:find("Last run kept", 1, true))
end
metrics.FrameTime = 0.025
record(0.016)
assert(delta.Text == "-10.0 FPS" and profileBox.Text ~= completeExport)
metrics.FrameTime = 0
record(0.016)
assert(not currentSample.fps and not delta.Text:find("FPS", 1, true))
metrics.FrameTime = 0.025
record(0.023)
assert(verdict.Text ~= pinnedVerdict and currentSample.p95 > before.p95)
assert(nowBars[1].Visible and beforeBars[1].Visible and nowBars[1].Size.Y.Offset > beforeBars[1].Size.Y.Offset)
assert(writeCount == 2 and savedSample.p95 == before.p95)
assert(slowCount.Text == "Missed goal" and not target60)
assert(not string.find(missed[3].Text, "100.0%", 1, true))
goalBtn.MouseButton1Click:fire()
assert(slowCount.Text == "Missed goal" and target60)
assert(string.find(missed[3].Text, "100.0%", 1, true))
goalBtn.MouseButton1Click:fire()
assert(slowCount.Text == "Missed goal" and not target60)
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
assert(currentSample.context == "server" and not currentSample.fps and writeCount == 7)
for _, invalid in ipairs({"old", {}, {context = "client", n = 1200}}) do
	setting = invalid
	assert(not readSaved())
end
for key, value in pairs({context = "invalid", fps = -12, n = 0, p95 = 0/0, bins = {}}) do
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

-- A silent settings write failure must not confirm a stale optional FPS.
local withFps = summarizeCapture(table.create(100, 16667)) :: Sample
withFps.context, withFps.fps = "client", 60
saveBefore(withFps)
assert(savedSample and setting.fps == 60)
savedSample = nil
local withoutFps = table.clone(withFps)
withoutFps.fps = nil
ignoreWrite = true
saveBefore(withoutFps)
assert(not savedSample and readSaved().fps == 60)
