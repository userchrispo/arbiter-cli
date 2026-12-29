--!strict
-- Pure preview of a private list built entirely by prepending. No evaluation.
local optimizer = {}

local blocked: {[string]: boolean} = {
	getfenv = true, setfenv = true, rawset = true, loadstring = true,
	_G = true, _ENV = true, shared = true, debug = true,
}
local reserved: {[string]: boolean} = {}
for word in ("and break continue do else elseif end false for function if in local nil not or repeat return then true until while"):gmatch("%S+") do
	reserved[word] = true
end

local closes: {[string]: string} = {
	["("] = ")", ["["] = "]", ["{"] = "}",
	["function"] = "end", ["if"] = "end", ["do"] = "end", ["repeat"] = "until",
}
local closing: {[string]: boolean} = {
	[")"] = true, ["]"] = true, ["}"] = true, ["end"] = true, ["until"] = true,
}

-- Reject unsupported syntax or ambiguous built-ins anywhere, including after
-- the edit. Check function declarations across blank lines and line comments.
local function safeLine(raw: string, stack: {string}, declaration: boolean): (boolean, boolean)
	local cursor = 1
	while true do
		local at = raw:find("[%a_\"'%-(){}%[%]]", cursor)
		if not at then break end
		local token = raw:sub(at, at)
		cursor = at + 1
		if token == "-" and raw:sub(cursor, cursor) == "-" then break end
		if token == "'" or token == '"' then
			while cursor <= #raw and raw:sub(cursor, cursor) ~= token do
				if raw:sub(cursor, cursor) == "\\" then cursor += 1 end
				cursor += 1
			end
			if cursor > #raw then return false, false end
			cursor += 1
		elseif token:find("[%a_]") then
			token = raw:match("^[%a_][%w_]*", at) :: string
			cursor = at + #token
			if blocked[token] then return false, false end
			if token == "table" then
				if declaration or not raw:match("^table%.[%a_][%w_]*%s*%(", at) then return false, false end
			elseif token == "pairs" or token == "ipairs" then
				if declaration or not raw:match("^i?pairs%s*%(", at) then return false, false end
			end
		end
		declaration = token == "function"
		if closes[token] then
			if #stack >= 128 then return false, false end
			table.insert(stack, closes[token])
		elseif closing[token] and table.remove(stack) ~= token then
			return false, false
		end
	end
	return true, declaration
end

local id = "([%a_][%w_]*)"
local empty = "^%s*local%s+" .. id .. "%s*=%s*{%s*}%s*$"
local loop = "^%s*for%s+" .. id .. "%s*,%s*" .. id .. "%s+in%s+i?pairs%s*%(%s*" .. id .. "([:%a()]*)%s*%)%s+do%s*$"
local insert = "^(%s*)table%.insert%s*%(%s*" .. id .. "%s*,%s*1%s*,%s*" .. id .. "%s*%)(%s*)$"

type Row = {raw: string, start: number}
local function candidate(source: string, rows: {Row}, n: number)
	local indent, out, item, suffix = rows[n - 1].raw:match(insert)
	if not out or #out > 21 or reserved[out] or reserved[item] then return nil end
	if rows[n - 3].raw:match(empty) ~= out then return nil end
	local key, value, input, getter = rows[n - 2].raw:match(loop)
	if not key or reserved[key] or reserved[value] or reserved[input] then return nil end
	-- Leave this header untouched. A hierarchy read is still performed
	-- once, on the same receiver, before any insertions.
	if getter ~= "" and getter ~= ":GetChildren()" and getter ~= ":GetDescendants()" then return nil end
	if key == value or out == key or out == value or out == input then return nil end
	if item ~= key and item ~= value then return nil end
	local base = rows[n].raw:match("^(%s*)end%s*$")
	if not base or #indent > 24 or #base > 24 then return nil end
	local start = rows[n - 1].start
	local stop = rows[n].start + #rows[n].raw - 1
	local newline = source:sub(start + #rows[n - 1].raw, rows[n].start - 1)
	local lo, hi = "lo", "hi"
	if out == lo or out == hi then lo, hi = "left", "right" end
	-- Both generated locals are confined to the new loop. The destination
	-- cannot escape between its empty initializer and the end of the copy.
	local low, high = out .. "[" .. lo .. "]", out .. "[" .. hi .. "]"
	local after = table.concat({
		indent .. "table.insert(" .. out .. ", " .. item .. ")" .. suffix,
		rows[n].raw,
		base .. "for " .. lo .. " = 1, #" .. out .. " / 2 do",
		indent .. "local " .. hi .. " = #" .. out .. " + 1 - " .. lo,
		indent .. low .. ", " .. high .. " = " .. high .. ", " .. low,
		base .. "end",
	}, newline)
	if #after > 400 or stop - start + 1 > 400 then return nil end
	return {
		kind = "ArrayReverse",
		title = "Build lists with fewer moves",
		why = "Each new item pushes earlier items back. Adding to the end and flipping the list once can save time on long lists.",
		verify = "Check that every item is still in the same order, including duplicates.",
		line = n - 1,
		before = source:sub(start, stop),
		after = after,
		replacement = source:sub(1, start - 1) .. after .. source:sub(stop + 1),
	}
end

function optimizer.find(source: string)
	local none = "No matching list found."
	if type(source) ~= "string" or #source > 131072 then return nil, "Choose a script up to 128 KiB." end
	if not source:find("table.insert", 1, true) then return nil, none end
	if source:find("%[=*%[") or source:find("`", 1, true)
		or source:find("[%z\1-\8\11\12\14-\31\127]") or not utf8.len(source) then
		return nil, "Choose a script without multiline strings, long comments or interpolation."
	end
	local stack: {string} = {}
	local rows: {Row} = {}
	local declaration = false
	local plan = nil
	local start = 1
	while start <= #source do
		local newline = source:find("\n", start, true) or (#source + 1)
		local stop = newline - 1
		if newline <= #source and source:sub(stop, stop) == "\r" then stop -= 1 end
		local raw = source:sub(start, stop)
		if #rows >= 4096 or #raw > 1024 or raw:find("\r", 1, true) then
			return nil, "Unsupported line length, line count or line ending."
		end
		local safe, following = safeLine(raw, stack, declaration)
		if not safe then return nil, "Arbiter could not verify this list uses standard functions." end
		declaration = following
		table.insert(rows, {raw = raw, start = start})
		if not plan and #rows >= 4 and raw:match("^%s*end%s*$") then
			plan = candidate(source, rows, #rows)
		end
		start = newline + 1
	end
	if #stack > 0 then return nil, "Check the script's block structure." end
	if not plan then return nil, none end
	return plan, nil
end

return optimizer
