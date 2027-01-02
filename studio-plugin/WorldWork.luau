--!strict
-- Return a reviewable edit only. No game access, source execution or writes.
local rule = {}
type Plan = {
	kind: string,
	line: number,
	before: string,
	after: string,
	replacement: string,
	title: string,
	why: string,
	verify: string,
}

local roots: {[string]: boolean} = {workspace = true, script = true, game = true}
local unsafe: {[string]: boolean} = {
	_G = true, _ENV = true, shared = true, getfenv = true, setfenv = true, loadstring = true, rawset = true,
}
local open: {[string]: string} = {
	["("] = ")", ["["] = "]", ["{"] = "}", ["if"] = "end", ["function"] = "end", ["do"] = "end", ["repeat"] = "until",
}
local tests: {[string]: string} = {
	["==0"] = "==", ["<1"] = "==", ["<=0"] = "==", ["~=0"] = "~=", [">0"] = "~=", [">=1"] = "~=",
}

-- Mask single-line literals so text in a message or a comment cannot
-- establish the origin of an object. Reject unfinished and multiline tokens.
local function strip(raw: string): string?
	local pieces: {string} = {}
	local start = 1
	while start <= #raw do
		local at = raw:find("['\"%-]", start)
		if not at then table.insert(pieces, raw:sub(start)) break end
		table.insert(pieces, raw:sub(start, at - 1))
		local quote = raw:sub(at, at)
		start = at + 1
		if quote == "-" then
			if raw:sub(start, start) == "-" then break end
			table.insert(pieces, "-")
		else
			while start <= #raw and raw:sub(start, start) ~= quote do
				start += if raw:sub(start, start) == "\\" then 2 else 1
			end
			if start > #raw then return nil end
			start += 1
			table.insert(pieces, "@")
		end
	end
	return table.concat(pieces)
end

local function path(text: string): string?
	local first = text:match("^[%a_][%w_]*")
	if not first then return nil end
	local rest = text:sub(#first + 1):gsub("%.[%a_][%w_]*", "")
	if rest ~= "" then return nil end
	return first
end

-- Only a rooted property path or a single ordinary Roblox lookup can
-- introduce a named container. An arbitrary Lua table could define methods
-- with the same names and have entirely different behaviour.
local function origin(rhs: string): boolean
	local prefix, method = rhs:match("^([%w_%.]+):(%a+)%(%s*@%s*%)$")
	if prefix then
		if method ~= "WaitForChild" and method ~= "FindFirstChild"
			and not (prefix == "game" and method == "GetService") then return false end
		rhs = prefix
	end
	local first = path(rhs)
	return first ~= nil and roots[first] == true
end

local function validContext(lines: {string}, name: string, target: number): boolean
	local declaration = "^%s*local%s+()" .. name .. "%s*=%s*(.-)%s*$"
	local found = roots[name] == true
	local stack: {string} = {}
	local checkNext = false
	for i, code in ipairs(lines) do
		if checkNext and code:find("%S") then
			-- A following operator could change the value of the initializer.
			local word = code:match("^%s*([%a_][%w_]*)")
			if not word or word == "and" or word == "or" then return false end
			checkNext = false
		end
		local declared, rhs = code:match(declaration)
		if declared then
			if found or #stack > 0 or i >= target or not origin(rhs) then return false end
			found, checkNext = true, true
		end
		for pos, id in code:gmatch("()([%a_][%w_]*)") do
			if unsafe[id] then return false end
			if roots[id] or (id == name and pos ~= declared) then
				-- A bare use could be a binding, assignment or annotation.
				local at = pos + #id
				local method = code:match("^:(%a+)%(", at)
				if not (code:match("^%.[%a_]", at) or method and method ~= "typeof") then return false end
			end
		end
		-- Conservative structure check, not a full compiler.
		local tokens = code:gsub("([^%w_])", " %1 ")
		for token in tokens:gmatch("%S+") do
			if open[token] then
				if #stack >= 128 then return false end
				table.insert(stack, open[token])
			elseif token == ")" or token == "]" or token == "}" or token == "end" or token == "until" then
				if table.remove(stack) ~= token then return false end
			end
		end
	end
	return found and #stack == 0
end

local pattern = "^([ \t]*)(%a+)[ \t]+#[ \t]*([%a_][%w_.]*):(Get%a+)%([ \t]*%)[ \t]*([~<>=]=?)[ \t]*([01])[ \t]+(%a+)(.*)$"
local miss = "No simple check for an empty group of objects was found."

function rule.find(source: string): (Plan?, string?)
	if type(source) ~= "string" or #source > 131072 then return nil, "Choose a script up to 128 KiB." end
	if not source:find("#", 1, true) or not (source:find(":GetChildren(", 1, true) or source:find(":GetDescendants(", 1, true)) then
		return nil, miss
	end
	if source:find("%[=*%[") or source:find("`", 1, true) or source:find("[%z\1-\8\11\12\14-\31\127]") or not utf8.len(source) then
		return nil, "This script uses text that needs a manual review."
	end
	local lines: {string} = {}
	local plan: Plan? = nil
	local name: string? = nil
	local first = 1
	while first <= #source do
		local newline = source:find("\n", first, true) or #source + 1
		local last = newline - 1
		if newline <= #source and source:sub(last, last) == "\r" then last -= 1 end
		local raw = source:sub(first, last)
		if #lines >= 4096 or #raw > 1024 or raw:find("\r", 1, true) then return nil, miss end
		local code = strip(raw)
		if not code then return nil, "This script has an unfinished or multiline string." end
		table.insert(lines, code)
		local indent, keyword, object, method, operator, digit, suffix, rest = raw:match(pattern)
		if keyword and (method == "GetChildren" or method == "GetDescendants")
			and tests[operator .. digit] and (#object <= 96) and path(object)
			and (((keyword == "if" or keyword == "elseif") and suffix == "then") or (keyword == "while" and suffix == "do"))
			and (rest:match("^%s*$") or (keyword == "if" and rest:match("^%s+return%s+end%s*$"))) then
			if plan then return nil, "Several checks need review. No edits were made." end
			name = path(object)
			local arguments = if method == "GetChildren" then '"Instance"' else '"Instance", true'
			local after = indent .. keyword .. " " .. object .. ":FindFirstChildWhichIsA(" .. arguments .. ") "
				.. tests[operator .. digit] .. " nil " .. suffix .. rest
			if #raw > 240 or #after > 240 then return nil, miss end
			plan = {
				kind = "WorldEmpty", line = #lines, before = raw, after = after,
				replacement = source:sub(1, first - 1) .. after .. source:sub(last + 1),
				title = "Skip counting every object",
				why = "If the game checks a large group often, finding one object can save time by skipping the full list.",
				verify = "Test what happens when the first object appears and the last one leaves.",
			}
		end
		first = newline + 1
	end
	if not plan or not name then return nil, miss end
	if not validContext(lines, name, plan.line) then
		return nil, "Arbiter could not confirm which group this script checks. Keep the original code."
	end
	return plan, nil
end

return rule
