-- Standalone Luau. Only generated test strings are compiled or executed.
local find = require("../studio-plugin/TableWork").find
local accepted, rejected, comparisons = 0, 0, 0
local sample = [[local newest = {}
for _, card in ipairs(cards) do
	table.insert(newest, 1, card)
end
]]
local expected = [[local newest = {}
for _, card in ipairs(cards) do
	table.insert(newest, card)
end
for lo = 1, #newest / 2 do
	local hi = #newest + 1 - lo
	newest[lo], newest[hi] = newest[hi], newest[lo]
end
]]
local plan = assert(find(sample))
assert(plan.before == "\ttable.insert(newest, 1, card)\nend")
assert(plan.after == expected:sub(assert(expected:find("\ttable.insert", 1, true)), -2))
assert(plan.replacement == expected and plan.line == 3 and plan.kind == "ArrayReverse")
assert(#plan.title > 0 and #plan.why > 0 and #plan.verify > 0)

local payload = setmetatable({}, {__eq = error, __index = error})
local inputs = {
	{}, {false}, {1, false, 2}, {1, 2, 3, 4},
	{2, 1, 2, 1, 2}, {payload, {}, payload, newproxy(true)},
	{[2] = "gap", [4] = 0, [false] = false, str = true, [payload] = "key"},
	{1, 2, [4] = 4, [10] = false, id = payload},
	table.freeze({false, true, payload}),
	setmetatable({payload, false, {}}, {__iter = error, __len = error, __index = error}),
}
for _, n in ipairs({17, 64, 101, 1024}) do
	local values = table.create(n)
	for i = 1, n do values[i] = {id = i} end
	table.insert(inputs, values)
end
for _, method in ipairs({"ipairs", "pairs"}) do
	for _, field in ipairs({"k", "card"}) do
		for _, out in ipairs({"newest", "lo", "hi", "my_items", "left", "right"}) do
			for _, ending in ipairs({"\n", "\r\n"}) do
				local prefix = "--!strict\n-- table = nil\nreturn function(cards)\n"
					.. "local s = 'test \\' -- table = nil'\n"
					.. "local lo, hi, left, right = 7, 8, 9, 10\n"
					.. "local " .. out .. " = { }\n"
					.. "for k , card in " .. method .. "( cards ) do\n"
				local section = "    table.insert( " .. out .. ",1, " .. field .. " )  \nend"
				local suffix = "\nreturn " .. out .. "\nend"
				prefix = prefix:gsub("\n", ending)
				section = section:gsub("\n", ending)
				suffix = suffix:gsub("\n", ending)
				local source = prefix .. section .. suffix
				local proposal, reason = find(source)
				assert(proposal, reason)
				assert(proposal.before == section and proposal.line == 8)
				assert(proposal.replacement == prefix .. proposal.after .. suffix)
				assert(not proposal.after:gsub(ending, ""):find("[\r\n]"))
				assert(not find(proposal.replacement))
				local original = assert(loadstring(source))()
				local changed = assert(loadstring(proposal.replacement))()
				accepted += 1
				for _, items in ipairs(inputs) do
					local a, b = original(items), changed(items)
					assert(a ~= b and a ~= items and b ~= items and #a == #b)
					for i, value in ipairs(a) do assert(rawequal(value, b[i])) end
					comparisons += 1
				end
			end
		end
	end
end

-- A hierarchy getter stays in the header and runs exactly once per build.
for _, getter in ipairs({"GetChildren", "GetDescendants"}) do
	for _, iterator in ipairs({"ipairs", "pairs"}) do
		local header = iterator .. "(folder:" .. getter .. "())"
		local src = "return function(folder)\n" .. sample:gsub("ipairs%(cards%)", header) .. "return newest\nend"
		local candidate, reason = find(src)
		assert(candidate, reason)
		assert(candidate.replacement:find(header, 1, true))
		local before = assert(loadstring(src))()
		local after = assert(loadstring(candidate.replacement))()
		accepted += 1
		for _, cards in ipairs(inputs) do
			local reads = 0
			local folder = {}
			folder[getter] = function(self)
				assert(self == folder)
				reads += 1
				return cards
			end
			local a = before(folder)
			assert(reads == 1)
			local b = after(folder)
			assert(reads == 2 and #a == #b)
			for i, value in ipairs(a) do assert(rawequal(value, b[i])) end
			comparisons += 1
		end
	end
end

local function reject(source)
	local proposed, reason = find(source)
	assert(not proposed and type(reason) == "string", "unexpected preview: " .. tostring(source):sub(1, 200))
	rejected += 1
end
reject(nil)
reject("")
reject("--[[\n" .. sample .. "]]")
reject("local s = [=[\n" .. sample .. "]=]")
reject("local s = `\n" .. sample .. "`")
reject("local s = 'abc\\\n" .. sample)
reject("function f()\n" .. sample)
reject(sample .. "end")
reject(sample .. 'return newest, debug.info(1, "l")')
reject(sample .. "\0")
reject(sample .. "--\255")
reject(sample .. "table.insert = f")
reject(sample .. "ipairs = custom")
reject(sample .. "function\n-- gap\ntable.insert() end")
reject(sample .. "local function ipairs() end")
reject(sample .. "local function pairs() end")
reject(sample .. "local function f(table) end")
reject(sample .. "local a = table")
reject("local table = {}\n" .. sample)
reject("local my, ipairs = a, b\n" .. sample)
reject("local ipairs: any = other\n" .. sample)
reject("rawset({}, 'x', 1)\n" .. sample)
reject("setfenv(f, {})\n" .. sample)
reject("local env = getfenv()\n" .. sample)
reject("local env = _G\n" .. sample)
reject("local source = loadstring(s)\n" .. sample)
reject("local a = shared.a\n" .. sample)
reject("local a = {\n" .. sample)
reject("print(]\n" .. sample)
reject("print(1)\r" .. sample)
reject(string.rep("(", 129) .. string.rep(")", 129) .. "\n" .. sample)
reject(string.rep(" ", 1025) .. "\n" .. sample)
reject(string.rep("\n", 4096) .. sample)
reject(string.rep(" ", 131072) .. sample)
for _, rule in ipairs({
	{"local newest", "newest"},
	{"= {}", "= {1}"},
	{"= {}", "= existing"},
	{"= {}", "= {}\nlisten(newest)"},
	{"= {}", "= {}\nlocal function capture() return newest end"},
	{"= {}", "= {}\nnewest[1] = 3"},
	{"newest", string.rep("a", 22)},
	{"_, card", "newest, card"},
	{"_, card", "card, card"},
	{"_, card", "_, newest"},
	{"_, card", "_, table"},
	{"in ipairs%(cards%)", "in ipairs(newest)"},
	{"in ipairs%(cards%)", "in pairs(source.items)"},
	{"in ipairs%(cards%)", "in each(cards)"},
	{"in ipairs%(cards%)", "in cards"},
	{"in ipairs%(cards%)", "in ipairs(getSource())"},
	{"in ipairs%(cards%)", "in ipairs(folder:GetChildren(1))"},
	{"in ipairs%(cards%)", "in ipairs(folder:OtherMethod())"},
	{"in ipairs%(cards%)", "in ipairs(newest:GetChildren())"},
	{"in ipairs%(cards%)", "in ipairs(folder:GetDescendants():GetChildren())"},
	{"in ipairs%(cards%)", "in pairs(getSource(newest))"},
	{"table%.insert", "task.wait()\n table.insert"},
	{"table%.insert", "observe(newest)\n table.insert"},
	{"table%.insert", "other.table.insert"},
	{"newest, 1,", "alias, 1,"},
	{"newest, 1,", "newest, 2,"},
	{"newest, 1,", "newest, index,"},
	{"1, card", "1, nil"},
	{"1, card", "1, instance.Name"},
	{"1, card", "1, callback(card)"},
	{"1, card", "1, newValue"},
	{"1, card", "1, card, card"},
	{"1, card%)", "1, card) -- preserve me"},
	{"end\n", "print(newest)\nend\n"},
	{"end\n", "break\nend\n"},
	{"end\n", "end -- preserve me\n"},
	{"table%.insert", string.rep(" ", 25) .. "table.insert"},
}) do
	local changed = sample:gsub(rule[1], rule[2])
	assert(changed ~= sample)
	reject(changed)
end
print(accepted .. " source pairs, " .. comparisons .. " reversed lists, " .. rejected .. " declined cases")
