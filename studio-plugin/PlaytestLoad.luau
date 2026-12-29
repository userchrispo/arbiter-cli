--!strict
-- Optional client-only snapshots. The host owns playtest state and cadence.
local PlaytestLoad = {}
local fields = {
	{"physicsMs", "PhysicsStepTime"},
	{"scene", "SceneDrawcallCount", "Game world", "Walk the same route. Does play slow down when more objects appear?"},
	{"shadows", "ShadowsDrawcallCount", "Shadows", "Follow the same route and watch when more objects cast shadows."},
	{"ui2d", "UI2DDrawcallCount", "2D interface", "Open and close the same menu. Does it redraw while nothing changes?"},
	{"ui3d", "UI3DDrawcallCount", "3D interface", "Repeat the same menu action and check any 3D item previews."},
}

type Range = {low: number, high: number}
type Summary = {checks: number, physicsMs: Range?, scene: Range?, shadows: Range?, ui2d: Range?, ui3d: Range?}

local function read(stats: any, name: string): number
	return stats[name]
end

function PlaytestLoad.new()
	local tracker = {}
	local checks, closed = 0, false
	local ranges: {[string]: Range} = {}
	for _, field in ipairs(fields) do
		ranges[field[1]] = {low = math.huge, high = 0}
	end

	function tracker:sample(stats: any)
		if closed or checks >= 40 then return end
		checks += 1
		for _, field in ipairs(fields) do
			local id = field[1]
			local range = ranges[id]
			if range then
				local ok, value = pcall(read, stats, field[2])
				-- Publish a range only if every sampled value was valid. Do
				-- not repeatedly probe a property unavailable on this client.
				if not ok or type(value) ~= "number" or not (value >= 0 and value <= 2147483647)
					or (id == "physicsMs" and value > 600) or (id ~= "physicsMs" and value % 1 ~= 0) then
					ranges[id] = nil
				else
					if id == "physicsMs" then value *= 1000 end
					range.low = math.min(range.low, value)
					range.high = math.max(range.high, value)
				end
			end
		end
	end

	function tracker:finish(): Summary?
		closed = true
		if checks == 0 or not next(ranges) then return nil end
		return {
			checks = checks, physicsMs = ranges.physicsMs, scene = ranges.scene,
			shadows = ranges.shadows, ui2d = ranges.ui2d, ui3d = ranges.ui3d,
		}
	end
	return tracker
end

local function rangeText(range: Range, physics: boolean): string
	local function show(n: number)
		if not physics then return tostring(n) end
		if n > 0 and n < 0.01 then return "<0.01" end
		return string.format("%.2f", n)
	end
	local low, high = show(range.low), show(range.high)
	if low == high then return low end
	return low .. " to " .. high
end

function PlaytestLoad.explain(summary: Summary?): string
	if not summary then
		return "No readings were available. Try recording in the player view after the scene loads."
	end
	local count = summary.checks == 1 and "1 spot check" or tostring(summary.checks) .. " spot checks"
	local lines = {count .. ". Brief pauses can be missed."}
	local physics = summary.physicsMs
	if physics then
		table.insert(lines, "Physics steps took " .. rangeText(physics, true) .. " ms.")
	end
	local largest = -1
	local tip = "Replay the action. Check moving objects and collisions in MicroProfiler to see when physics took longer."
	for i = 2, #fields do
		local field = fields[i]
		local range: Range? = (summary :: any)[field[1]]
		if range then
			if largest < 0 then table.insert(lines, "Drawing requests, lowest to highest") end
			table.insert(lines, field[3] .. "   " .. rangeText(range, false))
			local swing = range.high - range.low
			if swing > largest then
				largest = swing
				tip = field[4]
			end
		end
	end
	if largest == 0 then
		tip = "Drawing counts stayed steady. Replay the action in MicroProfiler to check what took time."
	elseif largest > 0 then
		tip ..= " Check the timing in MicroProfiler before editing."
	end
	table.insert(lines, tip)
	return table.concat(lines, "\n")
end

return PlaytestLoad
