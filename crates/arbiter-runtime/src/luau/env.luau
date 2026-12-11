-- Arbiter runtime: the globals a server script sees, require(), script start-up,
-- JSON, and the API the Rust side drives a world with (R.api).

local R = ...
local host, ST, TYPE, task, S = R.host, R.ST, R.TYPE, R.task, R.S
local newInstance = R.newInstance

R.config = R.config or {}

---------------------------------------------------------------------------- JSON

local function jsonString(s)
	return '"' .. s:gsub('[%c"\\]', function(c)
		if c == '"' then return '\\"' end
		if c == "\\" then return "\\\\" end
		if c == "\n" then return "\\n" end
		if c == "\r" then return "\\r" end
		if c == "\t" then return "\\t" end
		return ("\\u%04x"):format(string.byte(c))
	end) .. '"'
end

local function isArrayTable(t)
	local n = 0
	for k in t do
		if type(k) ~= "number" or k < 1 or k % 1 ~= 0 then
			return false
		end
		n += 1
	end
	return n == #t
end

local function encode(v, out, seen)
	local tv = type(v)
	if v == nil then
		out[#out + 1] = "null"
	elseif tv == "boolean" then
		out[#out + 1] = tostring(v)
	elseif tv == "number" then
		if v ~= v or v == math.huge or v == -math.huge then
			out[#out + 1] = "null"
		elseif v % 1 == 0 and math.abs(v) < 1e15 then
			out[#out + 1] = ("%d"):format(v)
		else
			out[#out + 1] = ("%.17g"):format(v)
		end
	elseif tv == "string" then
		out[#out + 1] = jsonString(v)
	elseif tv == "table" and not TYPE[v] then
		if seen[v] then
			error("Can't convert to JSON: tables cannot be cyclic", 0)
		end
		seen[v] = true
		if next(v) == nil or isArrayTable(v) then
			out[#out + 1] = "["
			for i, x in ipairs(v) do
				if i > 1 then out[#out + 1] = "," end
				encode(x, out, seen)
			end
			out[#out + 1] = "]"
		else
			out[#out + 1] = "{"
			local first = true
			local keys = {}
			for k in v do
				keys[#keys + 1] = k
			end
			table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
			for _, k in keys do
				if not first then out[#out + 1] = "," end
				first = false
				out[#out + 1] = jsonString(tostring(k))
				out[#out + 1] = ":"
				encode(v[k], out, seen)
			end
			out[#out + 1] = "}"
		end
		seen[v] = nil
	else
		error(("Can't convert to JSON: %s is not supported"):format(R.typeof(v)), 0)
	end
end

function R.jsonEncode(v)
	local out = {}
	encode(v, out, {})
	return table.concat(out)
end

function R.jsonDecode(str)
	if type(str) ~= "string" then
		error("Can't parse JSON", 2)
	end
	local i = 1
	local n = #str
	local function ws()
		while i <= n do
			local c = str:byte(i)
			if c == 32 or c == 9 or c == 10 or c == 13 then
				i += 1
			else
				break
			end
		end
	end
	local value
	local function fail()
		error("Can't parse JSON", 0)
	end
	local function str_()
		i += 1
		local parts = {}
		while true do
			if i > n then fail() end
			local c = str:sub(i, i)
			if c == '"' then
				i += 1
				break
			elseif c == "\\" then
				local e = str:sub(i + 1, i + 1)
				local map = { ['"'] = '"', ["\\"] = "\\", ["/"] = "/", b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }
				if map[e] then
					parts[#parts + 1] = map[e]
					i += 2
				elseif e == "u" then
					local code = tonumber(str:sub(i + 2, i + 5), 16)
					if not code then fail() end
					parts[#parts + 1] = utf8.char(code)
					i += 6
				else
					fail()
				end
			else
				parts[#parts + 1] = c
				i += 1
			end
		end
		return table.concat(parts)
	end
	function value()
		ws()
		local c = str:sub(i, i)
		if c == "{" then
			i += 1
			local t = {}
			ws()
			if str:sub(i, i) == "}" then
				i += 1
				return t
			end
			while true do
				ws()
				if str:sub(i, i) ~= '"' then fail() end
				local k = str_()
				ws()
				if str:sub(i, i) ~= ":" then fail() end
				i += 1
				t[k] = value()
				ws()
				local d = str:sub(i, i)
				i += 1
				if d == "}" then break end
				if d ~= "," then fail() end
			end
			return t
		elseif c == "[" then
			i += 1
			local t = {}
			ws()
			if str:sub(i, i) == "]" then
				i += 1
				return t
			end
			while true do
				t[#t + 1] = value()
				ws()
				local d = str:sub(i, i)
				i += 1
				if d == "]" then break end
				if d ~= "," then fail() end
			end
			return t
		elseif c == '"' then
			return str_()
		elseif str:sub(i, i + 3) == "true" then
			i += 4
			return true
		elseif str:sub(i, i + 4) == "false" then
			i += 5
			return false
		elseif str:sub(i, i + 3) == "null" then
			i += 4
			return nil
		else
			local num = str:match("^-?%d+%.?%d*[eE]?[-+]?%d*", i)
			if not num or #num == 0 then fail() end
			i += #num
			return tonumber(num) or fail()
		end
	end
	local v = value()
	ws()
	if i <= n then fail() end
	return v
end

---------------------------------------------------------------------------- export (to Rust)

local function export(v, depth, seen)
	local tv = type(v)
	if tv == "nil" or tv == "boolean" or tv == "number" or tv == "string" then
		return v
	end
	if R.isInstance(v) then
		return { __inst = R.METHODS.Instance.GetFullName(v), class = ST[v].ClassName }
	end
	local t = TYPE[v]
	if t then
		return { __t = t, s = tostring(v) }
	end
	if tv == "table" then
		depth = (depth or 0) + 1
		seen = seen or {}
		if depth > 8 or seen[v] then
			return { __t = "table", s = "..." }
		end
		seen[v] = true
		local out = {}
		for k, x in v do
			local kk = if type(k) == "string" or type(k) == "number" then k else tostring(k)
			out[kk] = export(x, depth, seen)
		end
		seen[v] = nil
		return out
	end
	return { __t = tv }
end
R.export = export

---------------------------------------------------------------------------- globals

local G = {}
R.G = G

for _, name in {
	"assert", "error", "pcall", "xpcall", "select", "tostring", "tonumber", "type", "ipairs", "pairs", "next",
	"rawget", "rawset", "rawequal", "rawlen", "setmetatable", "getmetatable", "unpack", "newproxy", "gcinfo",
	"getfenv", "setfenv",
} do
	G[name] = _G[name] or getfenv(0)[name]
end
G.typeof = R.typeof
G.string = string
G.table = table
G.bit32 = bit32
G.utf8 = utf8
G.coroutine = coroutine
G.buffer = buffer
G.vector = vector
G.task = task
local mathT = table.clone(math)
mathT.random = R.mathRandom
mathT.randomseed = R.mathRandomseed
G.math = mathT

local realDate = os.date
G.os = {
	time = function(t)
		if t ~= nil then
			return os.time(t)
		end
		return math.floor(R.EPOCH + S.now)
	end,
	clock = function() return S.now end,
	date = function(fmt, t) return realDate(fmt or "%c", t or math.floor(R.EPOCH + S.now)) end,
	difftime = function(a, b) return a - (b or 0) end,
}
G.debug = {
	traceback = debug.traceback,
	info = debug.info,
	profilebegin = function() end,
	profileend = function() end,
	setmemorycategory = function() end,
	resetmemorycategory = function() end,
	dumpcodesize = function() end,
}
G.collectgarbage = function(opt)
	if opt == "count" then
		return gcinfo()
	end
	error("collectgarbage only accepts 'count'", 2)
end
G.loadstring = function()
	return nil, "loadstring() is not available (LoadStringEnabled is off)"
end

local function logArgs(...)
	local t = table.pack(...)
	for i = 1, t.n do
		t[i] = tostring(t[i])
	end
	return table.concat(t, " ", 1, t.n)
end
G.print = function(...) host.log("print", logArgs(...)) end
G.warn = function(...) host.log("warn", logArgs(...)) end
G.printidentity = function() host.log("print", "Current identity is 2") end
G.tick = function() return R.EPOCH + S.now end
G.time = function() return S.now end
G.elapsedTime = function() return S.now end
G.wait = function(t)
	local d = task.wait(t)
	return d, S.now
end
G.Wait = G.wait
G.delay = function(t, f) task.delay(t, f) end
G.Delay = G.delay
G.spawn = function(f) task.defer(f) end
G.Spawn = G.spawn
G.version = function() return "0.650.0.6500000" end
G.settings = function()
	return { Physics = {}, Rendering = {}, Network = {}, Studio = {}, Diagnostics = {} }
end
G.UserSettings = function()
	error("UserSettings can only be used from a LocalScript", 2)
end
G.stats = function() return R.getService("Stats") end
G.shared = {}
G._G = {}

-- datatypes and libraries
for _, name in {
	"Vector3", "Vector2", "CFrame", "Color3", "UDim", "UDim2", "NumberRange", "TweenInfo", "Rect", "Ray",
	"Region3", "NumberSequence", "ColorSequence", "NumberSequenceKeypoint", "ColorSequenceKeypoint",
	"PhysicalProperties", "Font", "BrickColor", "CatalogSearchParams", "Random", "DateTime", "Enum", "Instance",
} do
	G[name] = R[name]
end

local function paramsType(tname, fields)
	return {
		new = function()
			local t = {}
			for k, v in fields() do
				t[k] = v
			end
			t.AddToFilter = function(self, x)
				local list = self.FilterDescendantsInstances
				if type(x) == "table" then
					for _, y in x do list[#list + 1] = y end
				else
					list[#list + 1] = x
				end
			end
			TYPE[t] = tname
			return t
		end,
	}
end
G.RaycastParams = paramsType("RaycastParams", function()
	return { FilterType = R.Enum.RaycastFilterType.Exclude, FilterDescendantsInstances = {}, IgnoreWater = false, CollisionGroup = "Default", RespectCanCollide = false, BruteForceAllSlow = false }
end)
G.OverlapParams = paramsType("OverlapParams", function()
	return { FilterType = R.Enum.RaycastFilterType.Exclude, FilterDescendantsInstances = {}, MaxParts = 0, CollisionGroup = "Default", RespectCanCollide = false, BruteForceAllSlow = false }
end)
local function simple(tname, n)
	return { new = function(...) local t = { ... }; TYPE[t] = tname; return t end }
end
G.Axes = simple("Axes")
G.Faces = simple("Faces")
G.Vector3int16 = { new = function(x, y, z) return R.v3(math.floor(x or 0), math.floor(y or 0), math.floor(z or 0)) end }
G.Vector2int16 = { new = function(x, y) return R.Vector2.new(math.floor(x or 0), math.floor(y or 0)) end }
G.Region3int16 = simple("Region3int16")
G.PathWaypoint = { new = function(p, a) local t = { Position = p, Action = a }; TYPE[t] = "PathWaypoint"; return t end }
G.SharedTable = { new = function(t) return table.clone(t or {}) end, clone = table.clone, size = function(t) local n = 0; for _ in t do n += 1 end; return n end }
G.DockWidgetPluginGuiInfo = { new = function() error("plugins are not available on a server", 2) end }

---------------------------------------------------------------------------- require

local modules = setmetatable({}, { __mode = "k" }) -- ModuleScript proxy -> { state, value, co }

local function makeEnv(scriptProxy)
	return setmetatable({ script = scriptProxy }, { __index = G })
end
R.makeEnv = makeEnv

local function loadChunk(proxy)
	local s = ST[proxy]
	if s.script == nil then
		return nil, ("%s has no source"):format(R.METHODS.Instance.GetFullName(proxy))
	end
	return host.loadscript(s.script, makeEnv(proxy), R.METHODS.Instance.GetFullName(proxy))
end

function R.require(target)
	if type(target) == "number" then
		R.event("require_asset_blocked", { assetId = target })
		error(("require(%d): loading modules by asset id is blocked in Arbiter's sandbox"):format(target), 2)
	end
	if type(target) == "string" then
		error("require by path string is not supported in Arbiter's sandbox", 2)
	end
	if not R.isInstance(target) or ST[target].ClassName ~= "ModuleScript" then
		error("Attempted to call require with invalid argument(s).", 2)
	end
	local m = modules[target]
	if m then
		while m.state == "loading" do
			if m.co == coroutine.running() then
				error("Requested module was required recursively", 2)
			end
			R.sleep(S.frame)
		end
		if m.state == "error" then
			error("Requested module experienced an error while loading", 2)
		end
		return m.value
	end
	m = { state = "loading", co = coroutine.running() }
	modules[target] = m
	local fn, err = loadChunk(target)
	if not fn then
		m.state = "error"
		R.report(err, "compile")
		error("Requested module experienced an error while loading", 2)
	end
	local res = table.pack(xpcall(fn, R.errh))
	if not res[1] then
		m.state = "error"
		R.report(res[2], "require")
		error("Requested module experienced an error while loading", 2)
	end
	if res.n ~= 2 then
		m.state = "error"
		error("Module code did not return exactly one value", 2)
	end
	m.state = "done"
	m.value = res[2]
	return res[2]
end
G.require = R.require

---------------------------------------------------------------------------- scripts

local RUNS_IN = { Workspace = true, ServerScriptService = true }

local function serviceOf(inst)
	local p = inst
	while p do
		local s = ST[p]
		if s.Parent == R.game then
			return s.ClassName
		end
		p = s.Parent
	end
	return nil
end

function R.runScript(proxy)
	local s = ST[proxy]
	if s.ran then
		return
	end
	s.ran = true
	local fn, err = loadChunk(proxy)
	if not fn then
		R.report(err, "compile")
		return
	end
	local co = R.newThread(fn)
	R.resume(co)
end

local function scriptEnabled(s)
	if s.props.Disabled == true or s.props.Enabled == false then
		return false
	end
	local rc = s.props.RunContext
	if R.typeof(rc) == "EnumItem" then
		return rc.Name ~= "Client"
	end
	return true
end

R.onReparent = function(inst, s, old, new)
	-- A server Script cloned into Workspace or ServerScriptService starts running.
	if s.ClassName == "Script" and not s.ran and s.script ~= nil and new ~= nil and scriptEnabled(s) then
		local svc = serviceOf(inst)
		if svc and RUNS_IN[svc] then
			task.defer(R.runScript, inst)
		end
	end
end

---------------------------------------------------------------------------- handler capture

R.promptList = {}
local promptSeen = setmetatable({}, { __mode = "k" })
local function trackPrompt(self)
	if not promptSeen[self] then
		promptSeen[self] = true
		R.promptList[#R.promptList + 1] = self
	end
	return nil
end
R.signalHooks.Triggered = trackPrompt
R.signalHooks.MouseClick = trackPrompt
R.signalHooks.Touched = trackPrompt
R.signalHooks.Activated = trackPrompt

---------------------------------------------------------------------------- API for Rust

local api = {}
R.api = api

local function segsOf(inst)
	local out = {}
	local p = inst
	while p and p ~= R.game do
		table.insert(out, 1, ST[p].Name)
		p = ST[p].Parent
	end
	return out
end

local function bySegs(segs)
	local cur = R.game
	for i = 1, #segs do
		cur = R.findChild(cur, segs[i])
		if not cur then
			return nil
		end
	end
	return cur
end
api.bySegs = bySegs

local function playerOf(userId)
	for _, p in R.playerList do
		if ST[p].props.UserId == userId then
			return p
		end
	end
	return nil
end

-- Turns the host's argument encoding into Luau values: { __path = {...} } becomes the
-- Instance at that path, { __v3 = {x,y,z} } a Vector3, { __cf = {...} } a CFrame.
local function decodeArg(v)
	if type(v) ~= "table" then
		return v
	end
	if v.__path then
		return bySegs(v.__path)
	end
	if v.__player then
		return playerOf(v.__player)
	end
	if v.__v3 then
		return R.v3(v.__v3[1], v.__v3[2], v.__v3[3])
	end
	if v.__cf then
		local c = v.__cf
		return R.CFrame.new(c[1], c[2], c[3])
	end
	if v.__enum then
		return R.Enum[v.__enum[1]][v.__enum[2]]
	end
	if v.__n then
		local arr = {}
		for i = 1, v.__n do
			arr[i] = decodeArg(v[i])
		end
		return arr
	end
	local out = {}
	for k, x in v do
		out[k] = decodeArg(x)
	end
	return out
end

function api.boot(cfg)
	R.config = cfg
	R.EPOCH = cfg.epoch or R.EPOCH
	R.game = R.fromStatic(0, nil)
	G.game = R.game
	G.Game = R.game
	R.getService("RunService") -- Heartbeat must exist before scripts connect to it
	R.workspace = R.getService("Workspace")
	R.players = R.getService("Players")
	G.workspace = R.workspace
	G.Workspace = R.workspace
	R.lookupsFrozen = true
	for _, path in cfg.scripts or {} do
		local inst = R.bySidPath(path)
		if inst then
			R.runScript(inst)
			R.runDeferred()
		else
			host.note("boot: script path did not resolve")
		end
	end
	R.runDeferred()
	return true
end

function api.addPlayer(userId, name)
	R.addPlayer(userId, name)
	R.runDeferred()
	return true
end

function api.removePlayer(userId)
	local ok = R.removePlayer(userId)
	R.runDeferred()
	return ok
end

function api.advance(seconds)
	R.advance(seconds)
	return S.now
end

function api.now()
	return S.now
end

function api.fire(userId, segs, args)
	local pl = playerOf(userId)
	if not pl then
		return { ok = false, why = "no such player" }
	end
	local remote = bySegs(segs)
	if not remote then
		return { ok = false, why = "remote not found" }
	end
	local class = ST[remote].ClassName
	if class ~= "RemoteEvent" and class ~= "UnreliableRemoteEvent" then
		return { ok = false, why = "not a RemoteEvent: " .. class }
	end
	local n = args.__n or #args
	local out = {}
	for i = 1, n do
		local ok, v = pcall(R.replicate, decodeArg(args[i]))
		if not ok then
			return { ok = false, why = "client could not send: " .. tostring(v) }
		end
		out[i] = v
	end
	local sig = R.signalOf(remote, "OnServerEvent")
	local listeners = sig:_count()
	sig:_fire(pl, table.unpack(out, 1, n))
	R.runDeferred()
	return { ok = true, listeners = listeners }
end

function api.invoke(userId, segs, args, timeout)
	local pl = playerOf(userId)
	local remote = bySegs(segs)
	if not pl or not remote or ST[remote].ClassName ~= "RemoteFunction" then
		return { ok = false, why = "remote function not found" }
	end
	local cb = ST[remote].callbacks and ST[remote].callbacks.OnServerInvoke
	if not cb then
		return { ok = false, why = "no OnServerInvoke" }
	end
	local n = args.__n or #args
	local out = {}
	for i = 1, n do
		local ok, v = pcall(R.replicate, decodeArg(args[i]))
		if not ok then
			return { ok = false, why = "client could not send: " .. tostring(v) }
		end
		out[i] = v
	end
	local result = { ok = true, done = false }
	task.spawn(function()
		local r = table.pack(pcall(cb, pl, table.unpack(out, 1, n)))
		result.done = true
		if r[1] then
			result.value = export(R.replicate(r[2]))
		else
			result.error = tostring(r[2])
			R.report(r[2], "OnServerInvoke")
		end
	end)
	R.runDeferred()
	local waited = 0
	while not result.done and waited < (timeout or 30) do
		R.advance(0.1)
		waited += 0.1
	end
	return result
end

local function characterRoot(pl)
	local c = ST[pl].props.Character
	return c and R.findChild(c, "HumanoidRootPart")
end

local function targetPart(inst)
	if R.isA(ST[inst].ClassName, "BasePart") then
		return inst
	end
	if R.isA(ST[inst].ClassName, "Model") then
		return inst.PrimaryPart or inst:FindFirstChildWhichIsA("BasePart", true)
	end
	local p = ST[inst].Parent
	while p do
		if R.isA(ST[p].ClassName, "BasePart") then
			return p
		end
		if R.isA(ST[p].ClassName, "Model") then
			return p.PrimaryPart or p:FindFirstChildWhichIsA("BasePart", true)
		end
		p = ST[p].Parent
	end
	return nil
end

-- Moves the player's character on top of a part (what a client can do by walking
-- or by teleporting itself, since the client owns its character's physics).
function api.moveTo(userId, target, touch)
	local pl = playerOf(userId)
	if not pl then return { ok = false, why = "no such player" } end
	local inst = if type(target) == "table" and target.__sid then R.bySidPath(host.path(target.__sid)) else bySegs(target)
	if not inst then return { ok = false, why = "target not found" } end
	local part = targetPart(inst)
	if not part then return { ok = false, why = "target has no part" } end
	local root = characterRoot(pl)
	if not root then return { ok = false, why = "no character" } end
	local size = part.Size
	local dest = part.CFrame * R.CFrame.new(0, size.Y / 2 + 3, 0)
	local model = ST[root].Parent
	model:PivotTo(R.CFrame.new(dest.Position.X, dest.Position.Y, dest.Position.Z))
	if touch then
		R.fireIf(part, "Touched", root)
		R.fireIf(root, "Touched", part)
	end
	R.runDeferred()
	return { ok = true, path = segsOf(part) }
end

function api.trigger(userId, segs)
	local pl = playerOf(userId)
	local inst = bySegs(segs)
	if not pl or not inst then
		return { ok = false, why = "not found" }
	end
	local class = ST[inst].ClassName
	local part = targetPart(inst)
	if part then
		api.moveTo(userId, segsOf(part), false)
	end
	if class == "ProximityPrompt" then
		R.fireIf(inst, "PromptButtonHoldBegan", pl)
		R.fireIf(inst, "Triggered", pl)
		R.fireIf(inst, "TriggerEnded", pl)
	elseif class == "ClickDetector" or class == "DragDetector" then
		R.fireIf(inst, "MouseClick", pl)
	elseif class == "Tool" then
		R.fireIf(inst, "Activated")
	elseif R.isA(class, "BasePart") then
		local root = characterRoot(pl)
		if root then
			R.fireIf(inst, "Touched", root)
		end
	else
		return { ok = false, why = "not triggerable: " .. class }
	end
	R.runDeferred()
	return { ok = true }
end

function api.passFinished(userId, passId, purchased)
	local pl = playerOf(userId)
	if not pl then return false end
	local mps = R.getService("MarketplaceService")
	R.fireIf(mps, "PromptGamePassPurchaseFinished", pl, passId, purchased)
	R.runDeferred()
	return true
end

function api.productFinished(userId, productId, purchased)
	local mps = R.getService("MarketplaceService")
	R.fireIf(mps, "PromptProductPurchaseFinished", userId, productId, purchased)
	R.runDeferred()
	return true
end

function api.setOwnsPass(userId, passId, owns)
	R.ownedPasses[userId] = R.ownedPasses[userId] or {}
	R.ownedPasses[userId][passId] = owns or nil
	return true
end

-- Delivers a developer-product receipt the way Roblox does, then runs time forward
-- until ProcessReceipt returns. The decision is reported back.
function api.receipt(userId, productId, purchaseId, spent)
	local cb = R.processReceipt
	if not cb then
		return { called = false }
	end
	local info = {
		PlayerId = userId,
		PlaceIdWherePurchased = R.config.placeId or 0,
		PurchaseId = purchaseId,
		ProductId = productId,
		CurrencySpent = spent or 100,
		CurrencyType = R.Enum.CurrencyType.Robux,
		ProductPurchaseChannel = R.Enum.ProductPurchaseChannel.InExperience,
	}
	local result = { called = true, done = false }
	task.spawn(function()
		local ok, d = pcall(cb, info)
		result.done = true
		if ok then
			if R.typeof(d) == "EnumItem" then
				result.decision = d.Name
			else
				result.decision = tostring(d)
			end
		else
			result.error = tostring(d)
			R.report(d, "ProcessReceipt")
		end
	end)
	R.runDeferred()
	local waited = 0
	while not result.done and waited < 60 do
		R.advance(0.25)
		waited += 0.25
	end
	return result
end

function api.close()
	for _, fn in R.closeHandlers do
		task.spawn(fn)
	end
	R.advance(30)
	return true
end

local function numericAttrs(inst)
	local out = {}
	for k, v in ST[inst].attrs do
		if type(v) == "number" or type(v) == "string" or type(v) == "boolean" then
			out[k] = v
		end
	end
	return out
end

-- The state the oracles check after every step.
function api.snapshot()
	local players = {}
	for _, pl in R.playerList do
		local s = ST[pl]
		local stats = {}
		local ls = R.findChild(pl, "leaderstats")
		if ls then
			for _, v in R.kidsOf(ls) do
				local vs = ST[v]
				if R.isA(vs.ClassName, "ValueBase") then
					stats[vs.Name] = vs.props.Value
				end
			end
		end
		players[#players + 1] = { userId = s.props.UserId, attrs = numericAttrs(pl), stats = stats }
	end
	return { now = S.now, players = players }
end

function api.profileDump()
	return R.profile or {}
end

function api.dsDump()
	local out = {}
	for storeKey, bucket in R.ds do
		local store = {}
		for key, rec in bucket do
			if not rec.removed then
				store[key] = export(rec.value)
			end
		end
		out[storeKey:gsub("%z", "/")] = store
	end
	return out
end

function api.inbox(userId)
	local box = R.inbox[userId] or {}
	R.inbox[userId] = {}
	local out = {}
	for i, m in box do
		local args = {}
		for j = 1, m.args.n or #m.args do
			args[j] = export(m.args[j])
		end
		out[i] = { remote = m.remote, args = args, n = m.args.n, t = m.t }
	end
	return out
end

-- Every server-side entry point a client can reach.
-- Where a handler's function was defined, so its parameter names can be read.
local function originOf(fn)
	if type(fn) ~= "function" then
		return nil
	end
	local src, line = debug.info(fn, "sl")
	return { src = src, line = line }
end

function api.handlers()
	local out = {}
	for _, r in R.remoteList do
		local s = ST[r]
		if not s.destroyed then
			if s.ClassName == "RemoteFunction" then
				if s.callbacks and s.callbacks.OnServerInvoke then
					out[#out + 1] = { path = segsOf(r), class = s.ClassName, event = "OnServerInvoke", count = 1, origin = originOf(s.callbacks.OnServerInvoke) }
				end
			else
				local sig = s.sigs and s.sigs.OnServerEvent
				out[#out + 1] = {
					path = segsOf(r),
					class = s.ClassName,
					event = "OnServerEvent",
					count = if sig then sig:_count() else 0,
					origin = sig and sig._conns[1] and originOf(sig._conns[1]._fn),
				}
			end
		end
	end
	for _, p in R.promptList do
		local s = ST[p]
		if not s.destroyed and s.sigs then
			for _, ev in { "Triggered", "MouseClick", "Touched", "Activated" } do
				local sig = s.sigs[ev]
				if sig and sig:_count() > 0 then
					out[#out + 1] = { path = segsOf(p), class = s.ClassName, event = ev, count = sig:_count() }
				end
			end
		end
	end
	local mps = R.serviceCache.MarketplaceService
	if mps then
		local s = ST[mps]
		for _, ev in { "PromptGamePassPurchaseFinished", "PromptProductPurchaseFinished", "PromptPurchaseFinished" } do
			local sig = s.sigs and s.sigs[ev]
			if sig and sig:_count() > 0 then
				out[#out + 1] = { path = { "MarketplaceService" }, class = "MarketplaceService", event = ev, count = sig:_count() }
			end
		end
	end
	if R.processReceipt then
		out[#out + 1] = { path = { "MarketplaceService" }, class = "MarketplaceService", event = "ProcessReceipt", count = 1 }
	end
	return out
end

-- Runs a snippet with the game's globals (used by tests and by `arbiter confirm --eval`).
function api.eval(fn)
	local env = makeEnv(nil)
	setfenv(fn, env)
	local r = table.pack(pcall(fn))
	return export(r)
end

function api.attr(userId, name)
	local pl = playerOf(userId)
	return pl and ST[pl].attrs[name]
end

function api.setAttr(userId, name, value)
	local pl = playerOf(userId)
	if pl then
		pl:SetAttribute(name, value)
	end
end

function api.export(v)
	return export(v)
end

return R
