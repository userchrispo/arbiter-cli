-- Standalone Luau uses frozen synthetic arrays with all traversal supplied free.
-- For native timing use Studio's Command Bar in a blank place in Edit mode.
local native = game ~= nil
if native then
	local run = game:GetService("RunService")
	assert(run:IsStudio() and run:IsEdit(), "Switch Studio to Edit mode")
end

local Mock = {}
Mock.__index = Mock
function Mock:IsA(kind) return kind == "Instance" or kind == "Folder" end
function Mock:GetChildren() return table.clone(self.children) end
function Mock:GetDescendants() return table.clone(self.all) end
function Mock:FindFirstChildWhichIsA(kind, recursive)
	for _, child in ipairs(if recursive then self.all else self.children) do
		if child:IsA(kind) then return child end
	end
	return nil
end

local created = {}
local function folder(parent)
	if native then
		local obj = Instance.new("Folder")
		table.insert(created, obj)
		obj.Parent = parent
		return obj
	end
	local obj = setmetatable({children = {}, all = {}, parent = parent}, Mock)
	if parent then table.insert(parent.children, obj) end
	while parent do
		table.insert(parent.all, obj)
		parent = parent.parent
	end
	return obj
end

local function hasChild(group)
	if #group:GetChildren() > 0 then return true end
	return false
end
local function firstChild(group)
	if group:FindFirstChildWhichIsA("Instance") ~= nil then return true end
	return false
end
local function noDescendants(group)
	if #group:GetDescendants() == 0 then return true end
	return false
end
local function noFirstDescendant(group)
	if group:FindFirstChildWhichIsA("Instance", true) == nil then return true end
	return false
end

local function summarize(times)
	table.sort(times)
	local sum = 0
	for _, t in times do sum += t end
	local mean, variance = sum / #times, 0
	for _, t in times do variance += (t - mean)^2 end
	return times[math.ceil(#times / 2)], math.sqrt(variance / #times)
end

local function compare(width, depth, loops, a, b)
	local populated, empty = folder(), folder()
	for _ = 1, width do
		local parent = populated
		for _ = 1, depth do parent = folder(parent) end
	end
	assert(#populated:GetChildren() == width and #populated:GetDescendants() == width * depth)
	local cases = {populated, populated, empty, populated}
	local expected = 0
	for i, group in ipairs(cases) do
		assert(a(group) == b(group))
		if a(group) then expected += i end
	end

	local function measure(query)
		if not native then collectgarbage("collect") end
		local sum, start = 0, os.clock()
		for _ = 1, loops do
			for i = 1, 4 do
				if query(cases[i]) then sum += i end
			end
		end
		local ms = (os.clock() - start) * 1000
		assert(sum == expected * loops)
		return ms
	end
	measure(a)
	measure(b)
	local before, after = {}, {}
	for i = 1, 31 do
		if i % 2 == 0 then
			before[i] = measure(a)
			after[i] = measure(b)
		else
			after[i] = measure(b)
			before[i] = measure(a)
		end
		if native then task.wait() end
	end
	local old, oldSD = summarize(before)
	local new, newSD = summarize(after)
	print(string.format("%s,%d,%d,%d,%.6f,%.6f,%.6f,%.6f,%.2f",
		if a == hasChild then "children" else "descendants",
		width, depth, 4 * loops, old, oldSD, new, newSD, old / new))
end

local ok, problem = pcall(function()
	print(if native then "Studio native, unparented folders" else "Synthetic Luau mock, free traversal")
	print("method,width,depth,checks,before_ms,before_sd,after_ms,after_sd,ratio")
	compare(0, 1, 5000, hasChild, firstChild)
	compare(1, 1, 5000, hasChild, firstChild)
	compare(32, 1, 5000, hasChild, firstChild)
	compare(256, 1, 2500, hasChild, firstChild)
	compare(1024, 1, 1000, hasChild, firstChild)
	compare(256, 16, 500, noDescendants, noFirstDescendant)
end)
for i = #created, 1, -1 do created[i]:Destroy() end
if not ok then error(problem) end
