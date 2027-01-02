-- Run with luau -O2 tests/membership.luau. The optional '-a emit' argument
-- prints just the fixed positive fixtures for luau-compile to validate.
local find = require("../studio-plugin/HierarchyMembership").find
local emit = ... == "emit"
local accepted, rejected = 0, 0

local function check(kind, line, prefix, before, after, suffix)
	local source = prefix .. before .. suffix
	local plan, reason = find(source)
	assert(plan, reason)
	assert(not reason and plan.kind == kind and plan.line == line)
	assert(plan.before == before and plan.after == after)
	assert(plan.replacement == prefix .. after .. suffix)
	assert(find(plan.replacement) == nil, "a preview must not reapply")
	-- Compile these source literals in the standalone Luau CLI without running them.
	assert(loadstring(source))
	assert(loadstring(plan.replacement))
	if emit then
		print("do\n" .. source .. "\nend")
		print("do\n" .. plan.replacement .. "\nend")
	end
	accepted += 1
end

local function reject(source)
	local plan, reason = find(source)
	assert(plan == nil and type(reason) == "string" and #reason > 0, "unexpected preview for " .. tostring(source):sub(1, 128))
	rejected += 1
end

local before = "if table.find(workspace:GetDescendants(), item) then"
local after = 'if typeof(item) == "Instance" and item ~= workspace and item:IsDescendantOf(workspace) then'
local bind = "local item = script.Parent\n"
local body = "\n\tprint(item)\nend"
local scriptText = bind .. before .. body
check("GetDescendants", 2, bind, before, after, body)
check("GetDescendants", 4, '--!strict\r\nlocal item = workspace:FindFirstChild("Launch Pad")\r\n-- test membership\r\n',
	before .. "  ", after .. "  ", "\r\n\tprint(item.Name)\r\nend\r\n")
check("GetChildren", 4, "local list = workspace:GetDescendants()\nlocal found = {}\nfor _, obj in ipairs(list) do\n",
	"\tif table.find( workspace:GetChildren(),obj ) then",
	'\tif typeof(obj) == "Instance" and obj.Parent == workspace then',
	"\n\t\ttable.insert(found, obj)\n\tend\nend\n")
check("GetDescendants", 2, "local function isPlaying(item)\n", "    " .. before, "    " .. after,
	"\n        return true\n    end\n    return false\nend")
check("GetDescendants", 2, "local item = items[1]\n", before, after, body)
check("GetDescendants", 4, "local log = 'it\\'s -- safe'\nlocal item = hit -- workspace = {}\n\n",
	before, after, "\n\tprint('typeof end', item)\nend")
check("GetChildren", 2, "for key, candidate_2 in pairs(visible) do\n",
	"  if table.find(workspace:GetChildren(), candidate_2) then",
	'  if typeof(candidate_2) == "Instance" and candidate_2.Parent == workspace then',
	"\n    print(candidate_2)\n  end\nend")

for _, expression in {
	"table.find(workspace:GetDescendants(), item, 2)",
	"table.find(workspace:GetDescendants(), getItem())",
	"table.find(workspace:GetDescendants(), item.Parent)",
	"table.find(workspace:GetDescendants(), items[1])",
	"table.find(workspace:GetDescendants(), item2)",
	"table.find(workspace:GetDescendants(), nil)",
	"table.find(workspace:GetDescendants(), item) == 1",
	"table.find(workspace:GetChildren(), item) or other",
	"not table.find(workspace:GetDescendants(), item)",
	"table.find(workspace:GetDescendants(item), item)",
	"table.find(workspace:GetDescendants(), ...)",
	"table.find(Workspace:GetDescendants(), item)",
	"table.find(workspace:GetChild(), item)",
	"mytable.find(workspace:GetDescendants(), item)",
	"my.table.find(workspace:GetDescendants(), item)",
	"table.find(other:GetChildren(), item)",
	"table.find(workspace:GetDescendants(),item .. '_')",
} do
	reject(bind .. "if " .. expression .. " then" .. body)
end
for _, prefix in {
	"local workspace = other", "local table = custom", "local typeof = test",
	"local a,workspace = a,b", "local workspace: any = custom", "function typeof(x) return x end",
	"local function f(table) return table end", "for workspace in pairs(list) do end",
	"local w = getfenv()", "local env = setfenv", "loadstring(code)()", "local a = _G",
	"workspace = other", "table.find = custom", "typeof = test", "local name = `{item}`",
	"local hint = [[multi]]", "--[=[long comment]=]", "local message = 'unfinished",
	"local t = {", "end", "print(]", "local u = 1\rprint(u)", "print('\0')", "--\255",
	string.rep("(", 129) .. string.rep(")", 129),
	string.rep(" ", 1025), string.rep("\n", 4097), string.rep(" ", 128 * 1024),
} do
	reject(prefix .. "\n" .. scriptText)
end
reject(nil)
reject("")
reject(before .. body)
reject("if true then\n" .. bind .. "end\n" .. before .. body)
reject(bind .. "local other = item\n" .. before .. body)
reject(bind .. "local index = table.find(workspace:GetDescendants(), item)")
reject(bind .. before .. " -- trailing comment" .. body)
reject(bind .. before .. body .. "\nlocal workspace = custom")
reject(bind .. before .. "\nprint(item)")
reject(bind .. before .. "\nuntil true")
reject(scriptText .. "\n" .. scriptText)
reject("--[[\n" .. scriptText .. "\n]]")
reject("local note = [==[\n" .. scriptText .. "\n]==]")
reject('local note = "' .. before .. '"')
reject("-- " .. before)
reject("local item = function()\n" .. before .. body .. "\nend")
reject("local item = x end do\n" .. before .. body)
reject("local function f(workspace)\n" .. scriptText .. "\nend")
reject("for _, table in ipairs(list) do\nif table.find(workspace:GetChildren(), table) then\nend\nend")
if not emit then print(accepted .. " accepted, " .. rejected .. " rejected") end
