-- Standalone Luau only. These values are synthetic, not Studio readings.
local sampler = require("../studio-plugin/PlaytestLoad")
local stats = {
	PhysicsStepTime = 0.0025, SceneDrawcallCount = 500, ShadowsDrawcallCount = 200,
	UI2DDrawcallCount = 40, UI3DDrawcallCount = 1, FrameTime = 1 / 60,
}
local empty = sampler.new()
assert(empty:finish() == nil and #sampler.explain(nil) > 0)
empty:sample(stats)
assert(empty:finish() == nil)

local t = sampler.new()
t:sample(stats)
local changed = table.clone(stats)
changed.PhysicsStepTime, changed.UI2DDrawcallCount = 0.001, 120
t:sample(changed)
local summary = assert(t:finish())
assert(summary.checks == 2 and summary.physicsMs.low == 1 and summary.physicsMs.high == 2.5)
assert(summary.scene.high == 500 and summary.shadows.low == 200)
assert(summary.ui2d.low == 40 and summary.ui2d.high == 120 and summary.ui3d.low == 1)
assert(sampler.explain(summary):find("menu", 1, true))
t:sample({})
assert(t:finish().checks == 2 and t:finish().scene.low == 500)

local reads = 0
local unavailable = setmetatable({}, {__index = function()
	reads += 1
	error("unavailable")
end})
local broken = sampler.new()
for _ = 1, 1200 do broken:sample(unavailable) end
assert(broken:finish() == nil and reads == 5)
for _, bad in ipairs({false, "0", -1, 0/0, math.huge, 2147483648, 0.1}) do
	local row = table.clone(stats)
	row.ShadowsDrawcallCount = bad
	local partial = sampler.new()
	partial:sample(stats)
	partial:sample(row)
	partial:sample(stats)
	local result = partial:finish()
	assert(not result.shadows and result.scene.high == 500 and result.checks == 3)
	assert(not sampler.explain(result):find("Shadows", 1, true))
end
local saturated = sampler.new()
local counted = setmetatable({}, {__index = function(_, key)
	reads += 1
	return stats[key]
end})
reads = 0
for _ = 1, 1200 do saturated:sample(counted) end
assert(saturated:finish().checks == 40 and reads == 200)
local keys = {"SceneDrawcallCount", "ShadowsDrawcallCount", "UI2DDrawcallCount", "UI3DDrawcallCount", "PhysicsStepTime"}
for mask = 0, 31 do
	local low, high = {}, {}
	for i, key in ipairs(keys) do
		if bit32.btest(mask, 2^(i-1)) then
			low[key] = (i == 5) and 0.0000001 or 1000000000
			high[key] = (i == 5) and 600 or 2147483647 - math.abs(i - 3)
		end
	end
	local current = sampler.new()
	current:sample(low)
	current:sample(high)
	local result = current:finish()
	assert((result == nil) == (mask == 0))
	local message = sampler.explain(result)
	assert(#message <= 420, message)
	assert(not message:find("FPS", 1, true))
end
local largest = sampler.new()
for _, high in ipairs({false, true}) do
	local extreme = {}
	for i, key in ipairs(keys) do
		if i == 5 then extreme[key] = high and 600 or 599.99999
		else extreme[key] = high and 2147483647 - math.abs(i - 3) or 1000000000 end
	end
	for _ = 1, 20 do largest:sample(extreme) end
end
assert(#sampler.explain(largest:finish()) <= 420)
local zero = sampler.new()
zero:sample({PhysicsStepTime = 601, SceneDrawcallCount = 0})
local valid = zero:finish()
assert(not valid.physicsMs and valid.scene.low == 0 and not valid.ui2d)
print("Checked 32 availability combinations, missing reads, caps, units, invalid data and teardown.")
print(sampler.explain(summary))

if ... ~= "bench" then return end
local function run(enabled)
	local tracker = enabled and sampler.new()
	local function lastFrame() return stats.FrameTime end
	local accum = 0
	local frames = table.create(1200)
	for i = 1, 1200 do
		frames[i] = math.round((1/60) * 1e6)
		local ok, dt = pcall(lastFrame)
		if ok and type(dt) == "number" and dt >= 1e-6 and dt <= 600 then accum += math.round(dt * 1e6) end
		if tracker and i % 30 == 0 then tracker:sample(stats) end
	end
	if tracker then assert(tracker:finish().checks == 40) end
	return accum + frames[100]
end
local function measure(enabled)
	collectgarbage("collect")
	local start = os.clock()
	for _ = 1, 150 do assert(run(enabled) == 16667 * 1201) end
	return (os.clock() - start) * 1000 / 150
end
local before, after, difference = {}, {}, {}
for pair = 0, 31 do
	local first, second = measure(pair % 2 == 0), measure(pair % 2 ~= 0)
	if pair > 0 then
		if pair % 2 == 0 then first, second = second, first end
		before[pair], after[pair], difference[pair] = first, second, second - first
		print("pair", pair, first, second)
	end
end
local function describe(label, samples)
	table.sort(samples)
	local mean, variance = 0, 0
	for _, value in ipairs(samples) do mean += value / #samples end
	for _, value in ipairs(samples) do variance += (value - mean)^2 / #samples end
	print(label, "ms per 1200 updates, median (population SD)", samples[16], math.sqrt(variance))
end
describe("Base", before)
describe("Sample", after)
describe("Paired difference", difference)
