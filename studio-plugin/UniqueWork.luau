--!strict
-- A pure source preview. Never run project text or inspect game objects.
local rule = {}
local word = "[%a_][%w_]*"
local names = "(" .. word .. ")"
local blocked: {[string]: boolean} = {
	getfenv=true, setfenv=true, rawset=true, loadstring=true, shared=true,
	_G=true, _ENV=true, debug=true, __src=true, __seen=true,
}
local builtin: {[string]: boolean} = {ipairs=true, type=true, rawlen=true, getmetatable=true, table=true}
local keywords: {[string]: boolean} = {}
for k in ("and break continue do else elseif end false for function if in local nil not or repeat return then true until while"):gmatch("%S+") do
	keywords[k] = true
end
local opens: {[string]: string} = {
	["("]=")", ["["]="]", ["{"]="}", ["function"]="end", ["if"]="end", ["do"]="end", ["repeat"]="until",
}
local close: {[string]: boolean} = { [")"]=true, ["]"]=true, ["}"]=true, ["end"]=true, ["until"]=true }

-- Inspect the whole file, including declarations below the candidate. Only
-- plain single-line strings and comments are supported. Treat a builtin as
-- safe only if the token is a direct call, never a declaration or alias.
local function inspect(line: string, stack: {string}, declaration: boolean): (boolean?, number)
	local pos, count = 1, 0
	while pos <= #line do
		local at = line:find("[%a_(){}%[%]'\"%-]", pos)
		if not at then break end
		local token = line:sub(at, at)
		pos = at + 1
		if token == "-" and line:sub(pos, pos) == "-" then break end
		if token == "'" or token == '"' then
			while pos <= #line and line:sub(pos, pos) ~= token do
				pos += (line:sub(pos, pos) == "\\" and 2 or 1)
			end
			if pos > #line then return nil, 0 end
			pos += 1
		elseif token:match("[%a_]") then
			token = line:match("^" .. word, at) :: string
			pos = at + #token
			if blocked[token] then return nil, 0 end
			if builtin[token] then
				local call = token == "table" and "^%." .. word .. "%s*%(" or "^%s*%("
				if declaration or not line:match(call, pos) then return nil, 0 end
			end
			if not keywords[token] then count += 1 end
		end
		if opens[token] then
			if #stack >= 128 then return nil, 0 end
			table.insert(stack, opens[token])
		elseif close[token] and table.remove(stack) ~= token then
			return nil, 0
		end
		declaration = token == "function"
	end
	return declaration, count
end

local empty = "^([ \t]*)local%s+" .. names .. "%s*=%s*{%s*}%s*$"
local loop = "^%s*for%s+" .. names .. "%s*,%s*" .. names .. "%s+in%s+ipairs%s*%(%s*" .. names .. "%s*%)%s+do%s*$"

local function preview(lines: {string}, i: number, newline: string)
	local pad, dest = lines[i]:match(empty)
	if not dest or #pad > 20 then return nil end
	local key, value, input = lines[i+1]:match(loop)
	if not key or key == value or key == dest or value == dest or input == dest then return nil end
	for _, name in ipairs({key, value, input, dest}) do
		if keywords[name] or builtin[name] or #name > 36 then return nil end
	end
	local args = "%s*%(%s*" .. dest .. "%s*,%s*" .. value .. "%s*%)"
	local search = "table%.find" .. args
	local branch = lines[i+2]
	if not branch:match("^%s*if%s+not%s+" .. search .. "%s+then%s*$")
		and not branch:match("^%s*if%s+" .. search .. "%s*==%s*nil%s+then%s*$") then return nil end
	if not lines[i+3]:match("^%s*table%.insert" .. args .. "%s*$")
		or not lines[i+4]:match("^%s*end%s*$") or not lines[i+5]:match("^%s*end%s*$") then return nil end
	for row = i, i + 5 do if #lines[row] > 140 then return nil end end

	-- Preserve the original search for non-primitives (including __eq), NaN,
	-- small inputs and tables with metatables. Only a new local list qualifies.
	local inner = pad .. "\t"
	local body = inner .. "\t"
	local out = {
		lines[i],
		pad .. "do",
		inner .. "local __src = " .. input,
		inner .. 'local __seen = getmetatable(__src) == nil and type(__src) == "table" and rawlen(__src) >= 128 and {} or nil',
		inner .. "for " .. key .. ", " .. value .. " in ipairs(__src) do",
		body .. 'if __seen and (type(' .. value .. ') == "string" or (type(' .. value .. ') == "number" and ' .. value .. " == " .. value .. ")) then",
		body .. "\tif __seen[" .. value .. "] then continue end",
		body .. "\t__seen[" .. value .. "] = true",
		body .. "elseif table.find(" .. dest .. ", " .. value .. ") then continue end",
		body .. "table.insert(" .. dest .. ", " .. value .. ")",
		inner .. "end",
		pad .. "end",
	}
	for _, line in ipairs(out) do if #line > 140 then return nil end end
	return table.concat(out, newline)
end

function rule.find(source: string)
	local skip = "No simple loop that removes duplicates from a list was found."
	if type(source) ~= "string" or #source > 131072 or not source:find("table.find", 1, true)
		or not source:find("table.insert", 1, true) or not source:find("ipairs", 1, true) then return nil, skip end
	if source:find("%[=*%[") or source:find("`", 1, true) or source:find("[%z\1-\8\11\12\14-\31\127]") or not utf8.len(source) then
		return nil, skip
	end
	local newline = source:find("\r\n", 1, true) and "\r\n" or "\n"
	local _, breaks = source:gsub("\n", "")
	if breaks > 4095 then return nil, skip end
	local lines = source:split(newline)
	local stack: {string} = {}
	local plan = nil
	local declaration = false
	local start, namesSeen = 1, 0
	for i, line in ipairs(lines) do
		if #line > 1024 or line:find("[\r\n]") then return nil, skip end
		local state, count = inspect(line, stack, declaration)
		if state == nil then return nil, skip end
		declaration = state
		-- Conservative bound on identifiers, leaving space for added locals.
		namesSeen += count
		if namesSeen > 180 then return nil, skip end
		if i + 5 <= #lines and line:find("local", 1, true) then
			local after = preview(lines, i, newline)
			if after then
				if plan then return nil, "More than one matching list needs review." end
				local before = table.concat(lines, newline, i, i + 5)
				plan = {
					kind = "UniqueList", line = i, before = before, after = after,
					replacement = source:sub(1, start - 1) .. after .. source:sub(start + #before),
					title = "Keep the first copy of each item",
					why = "The game searches the list again for every item. Remembering names and numbers can save time on long lists.",
					verify = "Try a long list with many different names or IDs. Check the order and duplicates. Skip tiny lists.",
				}
			end
		end
		start += #line + #newline
	end
	if #stack > 0 or not plan then return nil, skip end
	return plan, nil
end

return rule
