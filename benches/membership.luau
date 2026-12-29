--!nonstrict
-- Run luau -O2 benches/membership.luau for the standalone algorithm experiment.
-- To measure native APIs, paste into the Studio Command Bar in Edit mode.
-- This creates temporary Folders outside the place's hierarchy.
local studio = game ~= nil
if studio then
	local run = game:GetService("RunService")
	assert(run:IsStudio() and run:IsEdit(), "Use Studio in Edit mode")
end

local Node = {}
Node.__index = Node
local temporary = {}
local function node(parent)
	if studio then
		local child = Instance.new("Folder")
		table.insert(temporary, child)
		child.Parent = parent
		return child
	end
	local child = setmetatable({Parent = parent, children = {}}, Node)
	if parent then table.insert(parent.children, child) end
	return child
end

local function reparent(child, target)
	if studio then
		child.Parent = target
		return
	end
	local old = child.Parent
	if old then table.remove(old.children, assert(table.find(old.children, child))) end
	child.Parent = target
	if target then table.insert(target.children, child) end
end

-- Luau CLI has no Roblox instances. Model type checking only for our own fixtures.
local function mockType(value)
	if getmetatable(value) == Node then return "Instance" end
	return type(value)
end
local typeof = if studio then typeof else mockType

function Node:GetChildren()
	return table.clone(self.children)
end

function Node:GetDescendants()
	-- Breadth-first, with the exact capacity supplied free on timed fixtures.
	local snapshot = table.create(self.capacity or 0)
	local pos, count = 1, #self.children
	table.move(self.children, 1, count, 1, snapshot)
	while pos <= count do
		local children = snapshot[pos].children
		local n = #children
		if n > 0 then
			table.move(children, 1, n, count + 1, snapshot)
			count += n
		end
		pos += 1
	end
	return snapshot
end

function Node:IsDescendantOf(ancestor)
	local parent = self.Parent
	while parent do
		if parent == ancestor then return true end
		parent = parent.Parent
	end
	return false
end

local function findDescendant(workspace, candidate)
	if table.find(workspace:GetDescendants(), candidate) then return true end
	return false
end
local function directDescendant(workspace, candidate)
	if typeof(candidate) == "Instance" and candidate ~= workspace and candidate:IsDescendantOf(workspace) then return true end
	return false
end
local function findChild(workspace, candidate)
	if table.find(workspace:GetChildren(), candidate) then return true end
	return false
end
local function directChild(workspace, candidate)
	if typeof(candidate) == "Instance" and candidate.Parent == workspace then return true end
	return false
end

-- Separate control: give the baseline the full traversal for free.
-- Valid only on the frozen fixture, never a proposed game-side cache.
local function cloneAndFind(workspace, candidate)
	if table.find(table.clone(workspace.prebuilt), candidate) then return true end
	return false
end

local function verifyTransitions()
	local root, outside = node(), node()
	local a = node(root)
	local b = node(a)
	local c = node(b)
	local function expect(value, child, descendant)
		assert(findChild(root, value) == child and directChild(root, value) == child)
		assert(findDescendant(root, value) == descendant and directDescendant(root, value) == descendant)
	end
	expect(root, false, false)
	expect(a, true, true)
	expect(c, false, true)
	expect(nil, false, false)
	expect(false, false, false)
	expect(9, false, false)
	expect("a", false, false)
	expect({Parent = root, IsDescendantOf = error}, false, false)
	expect(setmetatable({}, {__index = error}), false, false)
	reparent(a, outside)
	expect(a, false, false)
	expect(c, false, false)
	reparent(b, root)
	expect(b, true, true)
	expect(c, false, true)
	reparent(b, nil)
	expect(c, false, false)
	reparent(c, root)
	expect(c, true, true)
end

local function fixture(width, depth)
	local root = node()
	local first, last, middle, leaf
	for branch = 1, width do
		local child = node(root)
		if branch == 1 then first = child end
		if branch == math.ceil(width / 2) then middle = child end
		last = child
		for _ = 2, depth do child = node(child) end
		leaf = child
	end
	if not studio then
		root.capacity = width * depth
		root.prebuilt = root:GetDescendants()
	end
	assert(#root:GetDescendants() == width * depth and #root:GetChildren() == width)
	local outside = node(node())
	-- The final nil is intentional. Use an explicit length, never #cases.
	local cases = table.pack(first, middle, last, leaf, root, node(), outside, {Parent = root}, "missing", nil)
	for i = 1, cases.n do
		local value = cases[i]
		assert(findChild(root, value) == directChild(root, value))
		assert(findDescendant(root, value) == directDescendant(root, value))
		if not studio then assert(cloneAndFind(root, value) == directDescendant(root, value)) end
	end
	return root, cases
end

local function batch(check, root, cases, repetitions)
	local checksum = 0
	local started = os.clock()
	for _ = 1, repetitions do
		for j = 1, cases.n do
			if check(root, cases[j]) then checksum += j end
		end
	end
	return (os.clock() - started) * 1000, checksum
end

local function stats(values)
	table.sort(values)
	local sum = 0
	for _, v in values do sum += v end
	local mean = sum / #values
	local sq = 0
	for _, v in values do sq += (v - mean)^2 end
	return values[math.ceil(#values / 2)], math.sqrt(sq / (#values - 1))
end

local function run(label, width, depth, repetitions, old, new)
	local root, cases = fixture(width, depth)
	local before, after = {}, {}
	local _, checksum = batch(old, root, cases, repetitions)
	local _, check = batch(new, root, cases, repetitions)
	assert(check == checksum)
	local function measure(f, times)
		if not studio then collectgarbage("collect") end
		local elapsed, result = batch(f, root, cases, repetitions)
		assert(result == checksum)
		table.insert(times, elapsed)
	end
	for pair = 1, 31 do
		if pair % 2 == 1 then
			measure(old, before)
			measure(new, after)
		else
			measure(new, after)
			measure(old, before)
		end
		if studio then
			task.wait()
		else
			print(string.format("pair,%s,%d,%d,%d,%d,%.9f,%.9f,%d", label, width, depth, repetitions * cases.n, pair, before[pair], after[pair], checksum))
		end
	end
	local bm, bs = stats(before)
	local am, as = stats(after)
	print(string.format("summary,%s,%d,%d,%d,%.6f,%.6f,%.6f,%.6f,%.2f,%d", label, width, depth, repetitions * cases.n, bm, bs, am, as, bm / am, checksum))
end

local ok, problem = pcall(function()
	verifyTransitions()
	print(if studio then "Studio Folder API timings" else "Standalone Luau mock timings")
	if not studio then print("pair,method,width,depth,queries,pair_number,before_ms,after_ms,checksum") end
	print("summary,method,width,depth,queries,before_median_ms,before_sd_ms,after_median_ms,after_sd_ms,ratio,checksum")
	run("children", 1, 1, 3000, findChild, directChild)
	run("descendants", 1, 1, 3000, findDescendant, directDescendant)
	run("children", 256, 16, 1000, findChild, directChild)
	run("descendants", 256, 16, 50, findDescendant, directDescendant)
	if not studio then run("clone-only", 256, 16, 300, cloneAndFind, directDescendant) end
	run("descendants", 1, 128, 500, findDescendant, directDescendant)
end)
for i = #temporary, 1, -1 do temporary[i]:Destroy() end
if not ok then error(problem) end
