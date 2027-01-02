-- Standalone Luau only. Compile and run fixed fixtures, never project code.
local find = require("../studio-plugin/TextWork").find
local emit = ... == "emit"
local changed, runs, rejected = 0, 0, 0
local init = 'local label = ""'
local header = "for _, item in ipairs(items) do"
local body = '    label ..= tostring(item.Name) .. "\\n"'
local block = table.concat({init,header,body,"end"}, "\n")

local function reject(source)
	local plan, reason = find(source)
	assert(not plan and type(reason)=="string", "unexpected preview for ".. tostring(source):sub(1, 160))
	rejected += 1
end

local function compile(target, eol, title)
	local prefix = "--!strict"..eol..'local note = "ipairs -- tostring table"'..eol.."local items = ..."..eol
	local suffix = eol.."return label"..eol
	local source = prefix..target..suffix
	local plan, reason = find(source)
	assert(plan, tostring(reason).." "..target)
	assert(plan.before == target and source:sub(#prefix+1, #prefix+#target) == target)
	assert(plan.replacement == prefix..plan.after..suffix and plan.line == 4)
	assert(plan.kind == "TextJoin" and plan.title and plan.why and plan.verify)
	assert(#plan.after < 1024 and #plan.after:split(eol) == 8)
	assert(not find(plan.replacement))
	local a, b = assert(loadstring(source)), assert(loadstring(plan.replacement))
	if emit then
		print("do"..eol..source.."end")
		print("do"..eol..plan.replacement.."end")
	end
	changed += 1
	return function(data)
		local result = a(data)
		assert(result == b(data), title)
		runs += 1
		return result
	end, a, b
end

local check, original, replacement = compile(block,"\n","inventory")
assert(check({{Name="X"},{Name="Y"}}) == "X\nY\n")
assert(check({{Name="X"},nil,{Name="Y"}}) == "X\n")
assert(check({}) == "")
assert(check({{Name="A\000B"},{Name="🎉"},{Name=""},{}}) == "A\000B\n🎉\n\nnil\n")
-- Getter and conversion both have observable side effects. A missing or
-- duplicated conversion, changed order or altered early failure must fail.
local function observe(fn, fail)
	local log, data = {}, {}
	for i=1,5 do
		local result = setmetatable({}, {
			__tostring=function()
				table.insert(log,"str"..i)
				if fail and i == 3 then error("stop") end
				return "row"..i
			end,
			__concat=error,
		})
		data[i] = setmetatable({}, {__index=function(_, key)
			assert(key=="Name")
			table.insert(log, "read"..i)
			return result
		end})
	end
	local ok, value = pcall(fn,data)
	assert(ok ~= fail)
	return table.concat(log,","), ok and value or ""
end
for _, fail in ipairs({false,true}) do
	local a, x = observe(original, fail)
	local b, y = observe(replacement, fail)
	assert(a==b and x==y)
	assert(a:find("read3,str3",1,true) and (a:find("read4",1,true)==nil)==fail)
end

for _, eol in ipairs({"\n","\r\n"}) do
	for _, assignment in ipairs({"label ..= ", "label = label .. "}) do
		for _, numeric in ipairs({false,true}) do
			local loop = numeric and "for i = 1, #items do" or header
			local access = numeric and "items[i]" or "item"
			for _, expr in ipairs({"tostring("..access..")", 'string.format("%s", '..access..')'}) do
				for _, endText in ipairs({"", ' .. ", "', [[ .. "\"--"]]}) do
					local code = table.concat({"\tlocal label = ''","\t"..loop,"\t\t"..assignment..expr..endText,"\tend"},eol)
					local compare = compile(code,eol,"row join")
					for _, n in ipairs({0,1,2,4,13,77,257}) do
						local rows = {}
						for i=1,n do rows[i] = "Test #"..i end
						compare(rows)
					end
				end
			end
		end
	end
end

for _, invalid in ipairs({
	"label ..= item", "label ..= item.Name", "label ..= tostring(label)",
	"label ..= tostring(item) .. sep", "label ..= tostring(other)", "label ..= tostring(item) .. item",
	"label ..= tostring(item.Name) -- note", "label ..= tostring(item)get()",
	"label ..= tostring(item.Name)..'x' .. other", "label ..= custom(item)",
	"label ..= tostring(item) .. foo()", "label ..= tostring(check(item))",
	"label ..= tostring(item)\nprint(label)", "label ..= tostring(item)\nbreak",
	"label ..= string.format(pattern, item)", "label ..= string.format('%s', label)",
	"label ..= tostring(item) .. '"..string.rep("x",110).."'", "label ..= tostring(item) .. '",
	"label ..= tostring(item) .. `item`","label ..= tostring(item) .. [[note]]",
}) do
	reject(init.."\n"..header.."\n"..invalid.."\nend")
end
for _, invalid in ipairs({
	"for _, item in pairs(items) do", "for item, item in ipairs(items) do", "for _, item in ipairs(label) do",
	"for label, item in ipairs(items) do","for _, item in ipairs(getItems()) do",
	"for i = 2, #items do","for i = 1, #items do","for _, item in ipairs(items) do -- keep",
}) do
	reject(init.."\n"..invalid.."\n"..body.."\nend")
end
for _, prefix in ipairs({
	"local __textParts = 0","local table = custom","local function tostring(x) return x end",
	"function\n-- split\nipairs(x) return x end","function string.format() end","table.concat=custom",
	"local string = custom","local tostring = custom","local ipairs = custom","local x = getfenv(0)",
	"local y=_G","setfenv(1, env)","rawset(env, 'x', nil)","local value = shared","loadstring(code)()",
	"end","local x = {","print(]","\r", "--\000", "--\255","--[[comment]]", "local x = 'start",
	string.rep(" ",1025),string.rep("\n",4096),string.rep("(",129)..string.rep(")",129),
	string.rep(" ",131073),
}) do
	reject(prefix.."\n"..block)
end
reject(nil)
reject(block.."\n"..block)
reject(block.."\nlocal __textParts = 0")
reject(block.."\nprint(debug.info(1, 'l'))")
reject("local function fn(table)\n"..block.."\nend")
reject("--[=[\n"..block.."\n]=]")
reject("-- "..block)
reject(block:gsub('local label = ""','label = ""'))
reject(block:gsub('local label = ""','local label = "start"'))
reject(block:gsub('local label = ""','local label = "" -- keep'))
reject(block:gsub("end$", "end -- keep"))
reject(block:gsub("\n","\r\n",1))
if not emit then print(changed, "positive pairs,", runs, "output checks,", rejected, "rejected") end
