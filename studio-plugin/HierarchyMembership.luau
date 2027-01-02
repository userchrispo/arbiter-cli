--!strict
-- Pure preview. The caller must verify Studio context, permissions and source
-- identity before offering any edit. This module never runs or writes a script.
local optimizer = {}

type Plan = {
	before: string,
	after: string,
	line: number,
	replacement: string,
	kind: string,
}

local forbidden: {[string]: boolean} = {
	_G = true, _ENV = true, shared = true, getfenv = true, setfenv = true,
	loadstring = true, rawset = true, typeof = true,
}
local reserved: {[string]: boolean} = {}
for word in ("and break continue do else elseif end false for function if in local nil not or repeat return then true until while workspace table"):gmatch("%S+") do
	reserved[word] = true
end

-- Remove comments and mask strings before inspecting identifiers. Multiline
-- tokens are explicitly unsupported. Keep strings distinct from empty space.
local function codeLine(line: string): string?
	local chunks: {string} = {}
	local cursor = 1
	while cursor <= #line do
		local at = line:find("['\"%-]", cursor)
		if not at then
			table.insert(chunks, line:sub(cursor))
			break
		end
		table.insert(chunks, line:sub(cursor, at - 1))
		local quote = line:sub(at, at)
		cursor = at + 1
		if quote == "-" then
			if line:sub(cursor, cursor) == "-" then break end
			table.insert(chunks, quote)
		else
			while cursor <= #line and line:sub(cursor, cursor) ~= quote do
				cursor += if line:sub(cursor, cursor) == "\\" then 2 else 1
			end
			if cursor > #line then return nil end
			cursor += 1
			table.insert(chunks, '"@"')
		end
	end
	return table.concat(chunks)
end

-- Only accept an immediately preceding binding. Restrict initializers to
-- simple values so a nested function or an end cannot change the scope.
local function binds(previous: string, name: string): boolean
	if reserved[name] or forbidden[name] or #name > 48 then return false end
	local id = "[%a_][%w_]*"
	local rhs = previous:match("^%s*local%s+" .. name .. "%s*=%s*(.-)%s*$")
	if rhs then
		if reserved[rhs] then return false end
		return rhs:match("^" .. id .. "$") ~= nil
			or rhs:match("^" .. id .. "%." .. id .. "$") ~= nil
			or rhs:match("^" .. id .. "%[%d+%]$") ~= nil
			or rhs:match("^" .. id .. ':FindFirstChild%(%s*"@"%s*%)$') ~= nil
	end
	return previous:match("^%s*for%s+" .. id .. "%s*,%s*" .. name .. "%s+in%s+i?pairs%(%s*" .. id .. "%s*%)%s+do%s*$") ~= nil
		or previous:match("^%s*local%s+function%s+" .. id .. "%(%s*" .. name .. "%s*%)%s*$") ~= nil
end

-- Reject protected names except for a few unambiguous member accesses. A
-- binding elsewhere in the file disqualifies the entire preview, even if
-- shadowing occurs in a scope that would not affect the condition.
local function safeNames(code: string): boolean
	for pos, name in code:gmatch("()([%a_][%w_]*)") do
		if forbidden[name] then return false end
		if name == "table" then
			if not code:match("^table%.insert%(", pos) then return false end
		elseif name == "workspace" then
			if not code:match("^workspace%.[%a_]", pos)
				and not code:match("^workspace:FindFirstChild%(", pos)
				and not code:match("^workspace:GetChildren%(", pos)
				and not code:match("^workspace:GetDescendants%(", pos) then
				return false
			end
		end
	end
	return true
end

local function condition(kind: string, name: string): string
	local guard = 'if typeof(' .. name .. ') == "Instance" and '
	if kind == "GetChildren" then
		return guard .. name .. ".Parent == workspace then"
	end
	return guard .. name .. " ~= workspace and " .. name .. ":IsDescendantOf(workspace) then"
end

local pattern = "^([ \t]*)if[ \t]+table%.find%([ \t]*workspace:(Get%a+)%([ \t]*%)[ \t]*,[ \t]*([%a_][%w_]*)[ \t]*%)[ \t]+then([ \t]*)$"
local close: {[string]: string} = {
	["("] = ")", ["{"] = "}", ["["] = "]",
	["if"] = "end", ["do"] = "end", ["function"] = "end", ["repeat"] = "until",
}

-- Cheap rejection of incomplete blocks and delimiters. This cannot establish
-- validity of the rest of the script. Start with a working, reviewed script.
local function balanced(code: string, stack: {string}): boolean
	-- Split punctuation from words. Spaces also keep adjacent tokens separate.
	local tokens = code:gsub("([^%w_])", " %1 ")
	for token in tokens:gmatch("%S+") do
		if close[token] then
			if #stack >= 128 then return false end
			table.insert(stack, close[token])
		elseif token == ")" or token == "]" or token == "}" or token == "end" or token == "until" then
			if table.remove(stack) ~= token then return false end
		end
	end
	return true
end

function optimizer.find(source: string): (Plan?, string?)
	if type(source) ~= "string" or #source > 128 * 1024 then
		return nil, "Choose a script up to 128 KiB."
	end
	local noCheck = "No supported Workspace membership check found."
	if not source:find("table.find(", 1, true) then return nil, noCheck end
	if source:find("%[=*%[") or source:find("`", 1, true) or source:find("[%z\1-\8\11\12\14-\31\127]") or not utf8.len(source) then
		return nil, "This preview needs plain Luau without multiline strings, long comments or interpolation."
	end
	local plan: Plan? = nil
	local previous = ""
	local stack: {string} = {}
	local start, number = 1, 1
	while start <= #source do
		if number > 4096 then return nil, "Choose a script up to 4,096 lines." end
		local newline = source:find("\n", start, true) or (#source + 1)
		local stop = newline - 1
		if newline <= #source and source:sub(stop, stop) == "\r" then stop -= 1 end
		local raw = source:sub(start, stop)
		if #raw > 1024 or raw:find("\r", 1, true) then return nil, "Unsupported line length or line ending." end
		local code = codeLine(raw)
		if not code then return nil, "Check for an unfinished or multiline string." end
		local indent, kind, name, trailing = raw:match(pattern)
		if kind == "GetDescendants" or kind == "GetChildren" then
			if plan then return nil, "Several checks found. Preview one at a time." end
			if not binds(previous, name) then
				return nil, "Use a simple local value declared directly above the membership check."
			end
			local after = indent .. condition(kind, name) .. trailing
			plan = {
				before = raw,
				after = after,
				line = number,
				kind = kind,
				replacement = source:sub(1, start - 1) .. after .. source:sub(stop + 1),
			}
		elseif not safeNames(code) then
			return nil, "This script uses globals or table operations outside the supported pattern."
		end

		if not balanced(code, stack) then return nil, "Check the script's block structure." end
		if code:find("%S") then previous = code end
		start, number = newline + 1, number + 1
	end
	if #stack ~= 0 then return nil, "The script has incomplete or unsupported blocks." end
	if not plan then return nil, noCheck end
	return plan, nil
end

return optimizer
