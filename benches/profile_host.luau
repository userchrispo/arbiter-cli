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
local toolbarMock = {CreateButton = function() return {Click = signal()} end}
local plugin = {
	Unloading = signal(),
	CreateToolbar = function() return toolbarMock end,
	CreateDockWidgetPluginGui = function() return panel end,
	GetSetting = function() return nil end,
}
local Instance = {new = function() return { MouseButton1Click = signal() } end}
local Enum = { InitialDockState = {}, TextXAlignment = {}, Font = {} }
local Color3 = { fromRGB = function() end }
local UDim2 = { new = function() end }
local DockWidgetPluginGuiInfo = { new = function() end }

-- INSERT ACTUAL PLUGIN HERE

local function toggle() profileBtn.MouseButton1Click:fire() end
local function idle()
	assert(not run.Heartbeat.callback and not state.callback)
end
local function start()
	toggle()
	assert(run.Heartbeat.callback and state.callback and profileBox.Text == "")
	run.Heartbeat:fire(0.4) -- setup interval, must be discarded
end
idle()
run.studio = false
toggle()
idle()
run.studio = true
run.running = false
toggle()
idle()
run.running = true

start()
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
panel.Enabled = false
enabledChanged:fire()
idle()
panel.Enabled = true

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
for _=1,100 do run.Heartbeat:fire(0.016) end
toggle()
idle()
assert(profileBox.Text == "")
json.JSONEncode = savedEncode
start()
metrics.InstanceCount = 113
for i = 1,1200 do
	run.Heartbeat:fire(if i == 300 then 0.04 else 1/60)
end
idle()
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
start()
plugin.Unloading:fire()
idle()
