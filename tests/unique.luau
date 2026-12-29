-- Standalone Luau. Only synthetic fixtures defined below are run.
local find = require("../studio-plugin/UniqueWork").find
local sample = [[local out = {}
for _, item in ipairs(items) do
	if not table.find(out, item) then
		table.insert(out, item)
	end
end]]
local expected = [[local out = {}
do
	local __src = items
	local __seen = getmetatable(__src) == nil and type(__src) == "table" and rawlen(__src) >= 128 and {} or nil
	for _, item in ipairs(__src) do
		if __seen and (type(item) == "string" or (type(item) == "number" and item == item)) then
			if __seen[item] then continue end
			__seen[item] = true
		elseif table.find(out, item) then continue end
		table.insert(out, item)
	end
end]]
local first = assert(find(sample))
assert(first.before == sample and first.replacement == expected and first.after == expected and first.line == 1)
assert(first.kind == "UniqueList" and #first.title > 0 and #first.why > 0 and #first.verify > 0)
local nan = 0/0
local trace = {}
local eq = {__eq = function(a,b)
	table.insert(trace, a.id .. "/" .. b.id)
	return a.group == b.group
end}
local a = setmetatable({id="a",group=1},eq)
local b = setmetatable({id="b",group=1},eq)
local c = setmetatable({id="c",group=2},eq)
local proxy1, proxy2 = newproxy(true), newproxy(true)
local payloads = {
	{}, {false,false,true}, {1,2,1,2,3}, {"same","same","different"},
	{1,2,nil,4,5}, {[3]=5,[6]=8}, table.freeze({"","1",1,0,-0.0}),
	setmetatable({"A","A","B"}, {__len=error,__iter=error,__index=error}),
}
local special = {
	"", "\0", "name", 0, -0.0, math.huge, -math.huge, 2^53, nan,
	1, "1", true, false, a, b, c, a, c, proxy1, proxy1, proxy2,
	{}, {}, math.log, math.log, vector.create(1,2,3), vector.create(1,2,3),
}
for _, n in ipairs({8,127,128,129,256,1024}) do
	local values, strings, numbers = {}, {}, {}
	for i = 1, n do
		values[i] = special[(i-1)%#special+1]
		strings[i] = "Inventory "..(i%301)
		numbers[i] = i % 401
	end
	table.insert(payloads, values)
	table.insert(payloads, strings)
	table.insert(payloads, numbers)
end
local withHole = table.create(256, "x")
withHole[24] = nil
table.insert(payloads, withHole)
table.insert(payloads, table.freeze(table.clone(withHole)))
table.insert(payloads, setmetatable(table.create(256, "x"), {__len=error,__iter=error,__index=error,__metatable=false}))
local accepted, comparisons, rejected = 0, 0, 0
local function check(source, prefix, suffix, line)
	local plan, reason = find(source)
	assert(plan, reason)
	assert(plan.line == line and source == prefix .. plan.before .. suffix)
	assert(plan.replacement == prefix .. plan.after .. suffix)
	assert(#plan.after <= 1024 and #plan.before <= 1024 and #plan.after:split("\n") <= 12)
	for _, row in ipairs(plan.after:split("\n")) do assert(#row <= 140) end
	assert(not find(plan.replacement))
	local before, after = assert(loadstring(source))(), assert(loadstring(plan.replacement))()
	accepted += 1
	for _, items in ipairs(payloads) do
		trace = {}
		local x = before(items)
		local beforeTrace = table.concat(trace,",")
		trace = {}
		local y = after(items)
		assert(beforeTrace == table.concat(trace,","))
		assert(#x == #y and x ~= y and x ~= items and y ~= items)
		for i, v in ipairs(x) do
			assert(rawequal(v, y[i]) or (type(v) == "number" and type(y[i]) == "number" and v ~= v and y[i] ~= y[i]))
			if type(v) == "number" and v == 0 then assert(1/v == 1/y[i]) end
		end
		comparisons += 1
	end
end
for _, destination in ipairs({"out","ids","cost_001"}) do
	for _, value in ipairs({"item","icon","row_10"}) do
		for _, newline in ipairs({"\n","\r\n"}) do
			for _, cond in ipairs({"if not table.find(out, item) then", "if table.find(out,item)==nil then"}) do
				local body = sample:gsub("if not .- then",cond):gsub("out",destination):gsub("item%f[^%w_]",value)
				body = ("    "..body:gsub("\n",newline.."    "))
				local prefix = ('--!strict\n-- getfenv is only a comment\nreturn function(items)\nlocal s = "table = fake"\n'):gsub("\n",newline)
				local suffix = newline .. "return " .. destination .. newline .. "end"
				check(prefix .. body .. suffix, prefix, suffix, 5)
			end
		end
	end
end
-- A custom equality method can change the input during iteration, or throw.
-- Both paths must run it at exactly the same point.
local function outcomes(block)
	local build = assert(loadstring("return function(items)\n"..block.."\nreturn out\nend"))()
	local items = table.create(256, "old")
	local calls = 0
	local custom = {__eq = function()
		calls += 1
		items[3] = "new"
		items[5] = nil
		return true
	end}
	items[1], items[2] = setmetatable({}, custom), setmetatable({}, custom)
	local out = build(items)
	assert(calls == 1 and #out == 3 and out[2] == "new" and out[3] == "old")
	custom.__eq = function() error("same failure", 0) end
	local ok, reason = pcall(build, items)
	assert(not ok and reason == "same failure")
end
outcomes(sample)
outcomes(first.replacement)

local function reject(source)
	local plan, reason = find(source)
	assert(plan == nil and type(reason) == "string", "unexpected preview: "..tostring(source):sub(1,120))
	rejected += 1
end
reject(nil)
reject("")
reject("--[[\n"..sample.."\n]]")
reject("local x = [=[\n"..sample.."\n]=]")
reject("local x = 'unfinished\n"..sample)
reject("local x = `template`\n"..sample)
reject(sample.."\n"..sample)
reject(sample.."\nend")
reject("print(]\n"..sample)
reject("function f()\n"..sample)
reject(sample.."\0")
reject(sample.."\n--\255")
reject(sample.."\nprint(1)\rprint(2)")
reject(string.rep("\n", 4096)..sample)
reject(string.rep(" ", 1025)..sample)
reject(string.rep(" ", 131072)..sample)
reject(string.rep("(",129)..string.rep(")",129).."\n"..sample)
reject(string.rep("local x = {}\n", 185)..sample)
for _, name in ipairs({"ipairs", "type", "table", "getmetatable", "rawlen", "__src", "__seen", "debug", "_G", "_ENV", "rawset", "getfenv", "setfenv", "shared", "loadstring"}) do
	reject("local "..name.." = test\n"..sample)
	reject(sample.."\nlocal function f("..name..") end")
	reject("function\n-- skip\n"..name.."() end\n"..sample)
end
for _, change in ipairs({
	{"local out", "out"}, {"{}", "initial"}, {"{}", "{1}"}, {"{}", "{}\nalias = out"},
	{"{}", "{}\nlocal function expose() return out end"}, {"{}", "{} -- keep"},
	{"_, item", "out, item"}, {"_, item", "item, item"}, {"_, item", "_, out"},
	{"ipairs%(items%)", "ipairs(out)"}, {"ipairs%(items%)", "ipairs(getItems())"},
	{"ipairs%(items%)", "pairs(items)"}, {"ipairs%(items%)", "ipairs(self.items)"},
	{"not table.find", "table.find"}, {"not table.find", "not custom.find"},
	{"find%(out, item%)", "find(out, item, 2)"}, {"insert%(out, item%)", "insert(other, item)"},
	{"insert%(out, item%)", "insert(out, item.id)"}, {"table.insert", "sideEffect()\n table.insert"},
	{"then\n", "then -- note\n"}, {"for _,", "for type,"}, {"out", "end"},
	{"out", string.rep("z", 37)}, {"table.insert", string.rep(" ",130).."table.insert"},
}) do
	local altered = sample:gsub(change[1], change[2])
	assert(altered ~= sample)
	reject(altered)
end
print(accepted.." compiled pairs, "..comparisons.." matching list and equality traces, "..rejected.." declined inputs")
