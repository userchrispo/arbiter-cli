-- Only synthetic strings generated below are compiled or executed.
local find = require("../studio-plugin/WorldWork").find
local positive, negative, compared = 0, 0, 0
local function compile(source)
	local fn, message = loadstring(source)
	assert(fn, message)
	return fn
end
local function reject(source)
	local plan, reason = find(source)
	assert(plan == nil and type(reason) == "string" and #reason > 0, "Unexpected edit: " .. tostring(source):sub(1, 160))
	negative += 1
end
local function accept(prefix, before, after, suffix)
	local scriptText = prefix .. before .. suffix
	local plan, reason = find(scriptText)
	assert(plan, reason)
	local _, lines = prefix:gsub("\n", "")
	assert(plan.kind == "WorldEmpty" and plan.line == lines + 1)
	assert(plan.before == before and plan.after == after)
	assert(plan.replacement == prefix .. after .. suffix)
	assert(#plan.title > 0 and #plan.why > 0 and #plan.verify > 0)
	assert(find(plan.replacement) == nil)
	positive += 1
	return compile(scriptText), compile(plan.replacement)
end

local root = {children = {}, all = {}}
function root:GetChildren() return table.clone(self.children) end
function root:GetDescendants() return table.clone(self.all) end
function root:FindFirstChildWhichIsA(class, recursive)
	assert(class == "Instance")
	return (if recursive then self.all else self.children)[1]
end
local contexts = {
	["workspace.Enemies"] = "",
	["script.Parent"] = "",
	enemies = 'local enemies = workspace:WaitForChild("Enemies")\n',
	panel = 'local panel = script.Parent\n',
	parts = "local parts = workspace:FindFirstChild('Enemies')\n",
	replicated = 'local replicated = game:GetService("ReplicatedStorage")\n',
}
local env = {
	workspace = {Enemies = root, WaitForChild = function() return root end, FindFirstChild = function() return root end},
	script = {Parent = root},
	game = {GetService = function() return root end},
}
for receiver, prefix in contexts do
	for _, method in ipairs({"GetChildren", "GetDescendants"}) do
		for _, op in ipairs({"== 0", "< 1", "<= 0", "~= 0", "> 0", ">= 1"}) do
			local empty = op == "== 0" or op == "< 1" or op == "<= 0"
			local arg = if method == "GetChildren" then '"Instance"' else '"Instance", true'
			local comparison = if empty then " == nil" else " ~= nil"
			local line = "\tif #" .. receiver .. ":" .. method .. "() " .. op .. " then  "
			local expected = "\tif " .. receiver .. ":FindFirstChildWhichIsA(" .. arg .. ")" .. comparison .. " then  "
			local f, g = accept(prefix .. "-- check only\n", line, expected, "\nreturn true\nend\nreturn false\n")
			setfenv(f, env)
			setfenv(g, env)
			for _, count in ipairs({0, 1, 32, 4096, 1, 0}) do
				root.children = table.create(count, {})
				root.all = table.create(count * 2, {})
				local value = if empty then count == 0 else count > 0
				assert(f() == value and g() == value)
				compared += 1
			end
		end
	end
end

local prefix = 'local group = workspace:WaitForChild("Map")\n'
local line = "if #group:GetChildren() > 0 then"
local updated = 'if group:FindFirstChildWhichIsA("Instance") ~= nil then'
local tail = "\nprint(1)\nend\n"
local fixture = prefix .. line .. tail
accept(prefix, line .. " return end", updated .. " return end", "\n")
accept(prefix .. 'local hint = "local group = bad" -- group = custom\n', line, updated, tail)
accept(prefix .. "if test then\n", "else" .. line, "else" .. updated, tail)
accept("local group = script.Parent\r\n", "while #group:GetChildren() < 1 do",
	'while group:FindFirstChildWhichIsA("Instance") == nil do', "\r\n\ttask.wait()\r\nend\r\n")
accept(prefix .. 'game:GetService("RunService").Heartbeat:Connect(function()\n', line, updated, tail .. "end)\n")

for _, value in {
	"if #group:GetChildren() > 1 then",
	"if #group:GetDescendants() == 1 then",
	"if #group:GetChildren() >= 0 then",
	"if #group:GetChildren() < 0 then",
	"if #group:GetChildren() == 0 or ready then",
	"if enabled and #group:GetChildren() > 0 then",
	"if #group:GetDescendants() > 0.5 then",
	"if #group:GetChildren() > x then",
	"if #group:GetChildren(1) == 0 then",
	"if #group:GetPlayers() == 0 then",
	"if #group:GetChild() == 0 then",
	"if #group.GetChildren() == 0 then",
	"if #group[1]:GetChildren() == 0 then",
	"if #findGroup():GetChildren() == 0 then",
	"if #workspace..Part:GetChildren() == 0 then",
	"return #group:GetChildren()",
	"local n = #group:GetChildren()",
	"-- " .. line,
	"print('" .. line .. "')",
	"local rule = [[" .. line .. "]]",
} do reject(prefix .. value .. tail) end
for _, unsafe in {
	"local workspace = fake", "local script = fake", "local group = custom",
	"workspace = custom", "local group: any = custom", "local workspace:typeof(fake) = fake",
	"local x = _G", "local env = getfenv()", "setfenv(1, custom)", "rawset(env,'workspace', fake)",
	"loadstring(text)()", "local x = shared", "local y = _ENV",
	"local custom = 'unfinished", "local h = `{n}`", "local s = [[multiple]]",
	"--[=[long]=]", "print('\0')", "--\255", "print(]", "end", "function f()",
	string.rep("(", 129) .. string.rep(")", 129), string.rep(" ", 1025),
	string.rep("\n", 4096), string.rep("-", 131072),
} do reject(unsafe .. "\n" .. fixture) end
for _, between in {
	"or custom", "and custom", "-- ignore\n\tor custom", ":: any", "group = other",
	"group, i = value, 1", "local group = script.Parent", "local function f(group)",
	"for group in pairs(t) do", "if true then local group = custom end", "group\n = custom",
} do reject(prefix .. between .. "\n" .. line .. tail) end
for _, unknown in {
	"local group = {}", "local group = input", "local group = getRoot()",
	"local group = workspace:Unknown('A')", "local group = workspace:GetService('Test')",
	"local group = workspace.Map or fake", "local group = (workspace.Map)", "local group = script.Parent; group = fake",
	"local group = workspace:FindFirstChild('X') or custom", "local group = workspace:GetChildren()",
	"local function f(group)", "if true then\nlocal group = script.Parent\nend",
} do reject(unknown .. "\n" .. line .. tail) end
reject(fixture .. line .. tail)
reject(fixture .. "group = custom\n")
reject(fixture .. "local function f(group) end\n")
reject(line .. tail)
reject(prefix .. line)
reject("--[[\n" .. fixture .. "]]")
reject("local text='line\\\n" .. fixture .. "'")
reject("local count = #'x'\n")
reject(nil)
print(positive, "positive pairs compiled,", negative, "skipped,", compared, "branch results matched")
