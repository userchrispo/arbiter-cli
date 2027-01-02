--!strict
-- Preview just one loop. Never execute project code or mutate a Studio object.
local TextWork = {}

local id = "[%a_][%w_]*"
local reserved: {[string]: boolean} = {}
for name in ("and break continue do else elseif end false for function if in local nil not or repeat return then true until while table string tostring ipairs"):gmatch("%S+") do
	reserved[name] = true
end
local unsafe: {[string]: boolean} = {
	_G=true, _ENV=true, getfenv=true, setfenv=true, loadstring=true,
	shared=true, rawset=true, debug=true, __textParts=true,
}
local open: {[string]: string} = {
	["("]=")", ["["]="]", ["{"]="}", ["if"]="end", ["do"]="end", ["function"]="end", ["repeat"]="until",
}

-- Preserve comments as a marker so they disqualify a proposed block. Reject
-- multiline tokens before scanning. A masked literal is distinct from a name.
local function mask(line: string): string?
	local parts: {string} = {}
	local i = 1
	while i <= #line do
		local pos = line:find("['\"%-]", i)
		if not pos then
			table.insert(parts, line:sub(i))
			break
		end
		table.insert(parts, line:sub(i, pos - 1))
		local c = line:sub(pos, pos)
		i = pos + 1
		if c == "-" then
			table.insert(parts, "-")
			if line:sub(i, i) == "-" then break end
		else
			while i <= #line and line:sub(i, i) ~= c do
				i += (line:sub(i, i) == "\\" and 2 or 1)
			end
			if i > #line then return nil end
			i += 1
			table.insert(parts, '"@"')
		end
	end
	return table.concat(parts)
end

local function safe(code: string, stack: {string}, previous: string): string?
	for pos, name in code:gmatch("()(" .. id .. ")") do
		if unsafe[name] then return nil end
		if previous == "function" and (name == "table" or name == "string" or name == "ipairs" or name == "tostring") then return nil end
		previous = name
		if name == "table" or name == "string" then
			if not code:match("^" .. name .. "%." .. id .. "%(", pos) then return nil end
		elseif name == "tostring" or name == "ipairs" then
			if not code:match("^" .. name .. "%(", pos) then return nil end
		end
	end
	local tokens = code:gsub("([^%w_])", " %1 ")
	for token in tokens:gmatch("%S+") do
		if open[token] then
			if #stack >= 128 then return nil end
			table.insert(stack, open[token])
		elseif token == ")" or token == "]" or token == "}" or token == "end" or token == "until" then
			if table.remove(stack) ~= token then return nil end
		end
	end
	return previous
end

-- Only ever store complete strings. Appending the original value directly
-- could invoke __concat and yield a non-string accumulator.
local function piece(rhs: string, value: string): boolean
	local base = rhs:gsub('%s*%.%.%s*"@"$', "")
	for _, field in ipairs({ "", "%." .. id }) do
		local argument = value .. field
		if base:match("^tostring%(%s*" .. argument .. "%s*%)$")
			or base:match('^string%.format%(%s*"@"%s*,%s*' .. argument .. "%s*%)$") then
			return true
		end
	end
	return false
end

local function valuePattern(header: string, dest: string): string?
	local k, v, list = header:match("^%s*for%s+(" .. id .. ")%s*,%s*(" .. id .. ")%s+in%s+ipairs%(%s*(" .. id .. ")%s*%)%s+do%s*$")
	if k then
		if reserved[k] or reserved[v] or reserved[list] or k == v or k == dest or v == dest or list == dest then return nil end
		return v
	end
	local index, array = header:match("^%s*for%s+(" .. id .. ")%s*=%s*1%s*,%s*#(" .. id .. ")%s+do%s*$")
	if index and index ~= dest and array ~= dest and index ~= array and not reserved[index] and not reserved[array] then
		return array .. "%[" .. index .. "%]"
	end
	return nil
end

local function preview(lines: {string}, n: number, newline: string): string?
	local first, header, body, last = lines[n], lines[n + 1], lines[n + 2], lines[n + 3]
	if #first > 140 or #header > 140 or #body > 140 or #last > 140 then return nil end
	local pad, name = first:match("^([ \t]*)local%s+(" .. id .. ")%s*=%s*([\"'])%3%s*$")
	if not pad or reserved[name] then return nil end
	if not last:match("^%s*end%s*$") then return nil end
	local value = valuePattern(header, name)
	if not value then return nil end
	local rhs = body:match("^%s*" .. name .. "%s*%.%.=%s*(.-)%s*$")
		or body:match("^%s*" .. name .. "%s*=%s*" .. name .. "%s*%.%.%s*(.-)%s*$")
	if not rhs then return nil end
	local code = mask(rhs)
	if not code or not piece(code, value) then return nil end
	local indent = pad .. "\t"
	local block = {
		first,
		pad .. "do",
		indent .. "local __textParts = {}",
		indent .. (header:gsub("^%s+", "")),
		indent .. "\t__textParts[#__textParts + 1] = " .. rhs,
		indent .. "end",
		indent .. name .. " = table.concat(__textParts)",
		pad .. "end",
	}
	for _, line in ipairs(block) do
		if #line > 140 then return nil end
	end
	return table.concat(block, newline)
end

function TextWork.find(source: string)
	local skip = "No supported loop that builds text one row at a time."
	if type(source) ~= "string" or #source > 131072 or not source:find("..", 1, true) then return nil, skip end
	if source:find("%[=*%[") or source:find("`", 1, true) or source:find("[%z\1-\8\11\12\14-\31\127]") or not utf8.len(source) then
		return nil, skip
	end
	if not source:find("tostring(", 1, true) and not source:find("string.format(", 1, true) then return nil, skip end
	local newline = source:find("\r\n", 1, true) and "\r\n" or "\n"
	local _, breaks = source:gsub("\n", "")
	if breaks > 4095 then return nil, skip end
	local lines = source:split(newline)
	local previous = ""
	local stack: {string} = {}
	local start = 1
	local plan = nil
	for i, line in ipairs(lines) do
		if #line > 1024 or line:find("[\r\n]") then return nil, skip end
		local code = mask(line)
		local last = code and safe(code, stack, previous)
		if not last then return nil, skip end
		previous = last
		if i + 3 <= #lines and line:find("local", 1, true) then
			local after = preview(lines, i, newline)
			if after then
				if plan then return nil, "More than one text loop matches. Review them separately." end
				local before = table.concat(lines, newline, i, i + 3)
				plan = {
					kind = "TextJoin", line = i, before = before, after = after,
					replacement = source:sub(1, start - 1) .. after .. source:sub(start + #before),
					title = "Build long text once",
					why = "The game copies all the earlier rows each time it adds one. Joining them once can save time on long lists.",
					verify = "Check the longest list for missing rows, spacing and order. Skip this edit for short lists.",
				}
			end
		end
		start += #line + #newline
	end
	if #stack ~= 0 or not plan then return nil, skip end
	return plan, nil
end

return TextWork
