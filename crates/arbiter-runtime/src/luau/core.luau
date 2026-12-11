-- Arbiter runtime: core of the mock Roblox server (scheduler, signals, datatypes).
-- Runs inside a sandboxed Luau VM owned by arbiter-runtime. Game code never sees this
-- chunk's locals; it only sees the objects these files hand to it.
-- Everything is deterministic: virtual time, a seeded PRNG, and every choice that a
-- real server would make by timing (which request finishes first, whether a DataStore
-- call fails) goes through host.choose so a run can be replayed exactly.

local host = ...
local R = {} -- shared between the prelude files (passed along by the Rust loader)
R.host = host
-- Real time spent in each thread, by where its function was defined (tuning only).
R.profile = host.profiling() and {} or nil

---------------------------------------------------------------------------- registries

-- value -> Roblox type name for typeof (Instances, datatypes, signals, EnumItems)
local TYPE = setmetatable({}, { __mode = "k" })
R.TYPE = TYPE

local rtypeof = typeof
function R.typeof(v)
	local t = TYPE[v]
	if t then
		return t
	end
	return rtypeof(v)
end

---------------------------------------------------------------------------- PRNG

-- Park-Miller minimal standard, exact in doubles.
local function newPrng(seed)
	local s = math.floor(math.abs(seed or 1)) % 2147483646 + 1
	local g = {}
	function g.next()
		s = (s * 48271) % 2147483647
		return s
	end
	function g.float()
		return (g.next() - 1) / 2147483646
	end
	return g
end
R.newPrng = newPrng
local seedStream = newPrng(host.seed())
R.seedStream = seedStream

---------------------------------------------------------------------------- errors

local function errh(e)
	return { msg = e, tb = debug.traceback(tostring(e), 2) }
end
R.errh = errh

local function report(e, where)
	local msg, tb
	if type(e) == "table" and e.msg ~= nil then
		msg, tb = e.msg, e.tb
	else
		msg, tb = e, ""
	end
	host.script_error(tostring(msg), tostring(tb or ""), where or "")
end
R.report = report

---------------------------------------------------------------------------- scheduler

local S = {
	now = 0,
	frame = 1 / 30,
	seq = 0,
	timers = {}, -- min-heap by (t, seq)
	deferred = {},
	threads = setmetatable({}, { __mode = "k" }), -- co -> true for threads we manage
	cancelled = setmetatable({}, { __mode = "k" }),
	heartbeat = nil, -- Signal, set by services
	stepped = nil,
}
R.S = S

local function heapPush(item)
	local h = S.timers
	h[#h + 1] = item
	local i = #h
	while i > 1 do
		local p = i // 2
		local a, b = h[p], h[i]
		if a.t < b.t or (a.t == b.t and a.seq < b.seq) then
			break
		end
		h[p], h[i] = b, a
		i = p
	end
end

local function heapPop()
	local h = S.timers
	local n = #h
	if n == 0 then
		return nil
	end
	local top = h[1]
	h[1] = h[n]
	h[n] = nil
	n -= 1
	local i = 1
	while true do
		local l, r, m = 2 * i, 2 * i + 1, i
		if l <= n and (h[l].t < h[m].t or (h[l].t == h[m].t and h[l].seq < h[m].seq)) then
			m = l
		end
		if r <= n and (h[r].t < h[m].t or (h[r].t == h[m].t and h[r].seq < h[m].seq)) then
			m = r
		end
		if m == i then
			break
		end
		h[m], h[i] = h[i], h[m]
		i = m
	end
	return top
end

local resumeDepth = 0
-- Resumes a thread the scheduler owns. Errors inside were already reported by the
-- thread's own xpcall wrapper; a raw error here means the thread was not wrapped.
local function resume(co, ...)
	if S.cancelled[co] or coroutine.status(co) ~= "suspended" then
		return
	end
	resumeDepth += 1
	local t0 = R.profile and host.wallclock()
	local ok, err = coroutine.resume(co, ...)
	if t0 and resumeDepth == 1 then
		local k = S.threadOrigin and S.threadOrigin[co] or "?"
		R.profile[k] = (R.profile[k] or 0) + (host.wallclock() - t0)
	end
	resumeDepth -= 1
	if not ok then
		report(err, "thread")
	end
end
R.resume = resume

-- Wraps fn in a coroutine whose errors are reported like Roblox's output window.
local function newThread(fn)
	local co = coroutine.create(function(...)
		local ok, e = xpcall(fn, errh, ...)
		if not ok then
			report(e, "thread")
		end
	end)
	S.threads[co] = true
	if R.profile then
		S.threadOrigin = S.threadOrigin or setmetatable({}, { __mode = "k" })
		local src, line = debug.info(fn, "sl")
		S.threadOrigin[co] = tostring(src) .. ":" .. tostring(line)
	end
	return co
end
R.newThread = newThread

local function schedule(co, t, ...)
	S.seq += 1
	heapPush({ t = t, seq = S.seq, co = co, args = table.pack(...) })
end
R.schedule = schedule

-- Yields the running thread for `dt` virtual seconds (at least one frame).
local function sleep(dt)
	local co = coroutine.running()
	local start = S.now
	dt = tonumber(dt) or 0
	if dt ~= dt or dt < S.frame then
		dt = S.frame
	end
	if dt == math.huge then
		coroutine.yield() -- never resumed
		return math.huge
	end
	schedule(co, S.now + dt)
	coroutine.yield()
	return S.now - start
end
R.sleep = sleep

-- Yields for a duration picked by the host from `options` (seconds). This is how a
-- yielding Roblox API (DataStore, HTTP, MarketplaceService) lets the controlled
-- scheduler decide which of two concurrent requests finishes first.
local function yieldAsync(kind, options)
	local i = host.choose(kind, #options)
	return sleep(options[i] or options[1])
end
R.yieldAsync = yieldAsync

local task = {}
R.task = task

local function toThread(f)
	if type(f) == "thread" then
		return f
	end
	if type(f) ~= "function" then
		error("invalid argument #1 to 'spawn' (function or thread expected)", 3)
	end
	return newThread(f)
end

function task.spawn(f, ...)
	local co = toThread(f)
	resume(co, ...)
	return co
end

function task.defer(f, ...)
	local co = toThread(f)
	S.deferred[#S.deferred + 1] = { co = co, args = table.pack(...) }
	return co
end

function task.delay(t, f, ...)
	local co = toThread(f)
	t = tonumber(t) or 0
	if t ~= t or t < 0 then
		t = 0
	end
	schedule(co, S.now + math.max(t, S.frame), ...)
	return co
end

function task.wait(t)
	return sleep(t)
end

function task.cancel(co)
	if type(co) ~= "thread" then
		error("invalid argument #1 to 'cancel' (thread expected)", 2)
	end
	S.cancelled[co] = true
	pcall(coroutine.close, co)
end

function task.synchronize() end
function task.desynchronize() end

local function runDeferred()
	local guard = 0
	while #S.deferred > 0 do
		local q = S.deferred
		S.deferred = {}
		for _, d in q do
			resume(d.co, table.unpack(d.args, 1, d.args.n))
		end
		guard += 1
		if guard > 10000 then
			host.note("deferred queue did not drain (re-entrant task.defer loop)")
			S.deferred = {}
			break
		end
	end
end
R.runDeferred = runDeferred

-- Advances one frame: due timers in (time, order) order, then Heartbeat, then deferred.
local function stepFrame()
	S.now += S.frame
	while true do
		local top = S.timers[1]
		if not top or top.t > S.now + 1e-9 then
			break
		end
		heapPop()
		resume(top.co, table.unpack(top.args, 1, top.args.n))
		runDeferred()
	end
	if S.stepped then
		S.stepped:_fire(S.now, S.frame)
	end
	if S.heartbeat then
		S.heartbeat:_fire(S.frame)
	end
	runDeferred()
end

-- Runs virtual time forward by `seconds`. Frames with nothing to do are skipped when
-- nobody listens to Heartbeat.
function R.advance(seconds)
	local target = S.now + seconds
	runDeferred()
	while S.now < target - 1e-9 do
		local listening = (S.heartbeat and S.heartbeat:_count() > 0)
			or (S.stepped and S.stepped:_count() > 0)
		if not listening then
			local top = S.timers[1]
			local nextT = if top then top.t else math.huge
			if nextT > target then
				S.now = target
				break
			end
			-- jump to one frame before the next timer
			local jump = nextT - S.frame
			if jump > S.now then
				S.now = jump
			end
		end
		stepFrame()
		host.tick()
	end
end

---------------------------------------------------------------------------- signals

local Signal = {}
Signal.__index = Signal
R.Signal = Signal

local Connection = {}
Connection.__index = Connection

function Connection:Disconnect()
	if self.Connected then
		self.Connected = false
		local s = self._signal
		for i, c in s._conns do
			if c == self then
				table.remove(s._conns, i)
				break
			end
		end
		if s._onDisconnect then
			s._onDisconnect(self)
		end
	end
end
Connection.disconnect = Connection.Disconnect

function R.newSignal(name, opts)
	local s = setmetatable({ _conns = {}, _waiting = {}, _name = name }, Signal)
	TYPE[s] = "RBXScriptSignal"
	if opts then
		s._onConnect = opts.onConnect
		s._onDisconnect = opts.onDisconnect
	end
	return s
end

function Signal:Connect(fn)
	if type(fn) ~= "function" then
		error("Attempt to connect failed: Passed value is not a function", 2)
	end
	local c = setmetatable({ Connected = true, _signal = self, _fn = fn }, Connection)
	TYPE[c] = "RBXScriptConnection"
	self._conns[#self._conns + 1] = c
	if self._onConnect then
		self._onConnect(c, fn)
	end
	return c
end
Signal.connect = Signal.Connect
Signal.ConnectParallel = Signal.Connect

function Signal:Once(fn)
	local c
	c = self:Connect(function(...)
		c:Disconnect()
		fn(...)
	end)
	return c
end

function Signal:Wait()
	local co = coroutine.running()
	self._waiting[#self._waiting + 1] = co
	return coroutine.yield()
end
Signal.wait = Signal.Wait

function Signal:_count()
	return #self._conns
end

-- Fires every connection in its own thread, then resumes threads in :Wait().
function Signal:_fire(...)
	local conns = table.clone(self._conns)
	for _, c in conns do
		if c.Connected then
			task.spawn(c._fn, ...)
		end
	end
	if #self._waiting > 0 then
		local w = self._waiting
		self._waiting = {}
		for _, co in w do
			resume(co, ...)
		end
	end
end

---------------------------------------------------------------------------- datatypes

local function lockMeta(mt, tname)
	mt.__metatable = "The metatable is locked"
	mt.__newindex = function(_, k)
		error(("%s cannot be assigned to"):format(tostring(k)), 2)
	end
	mt.__type = tname
end

local function makeType(tname)
	local mt = {}
	local methods = {}
	lockMeta(mt, tname)
	local getters = {}
	mt.__index = function(self, k)
		local g = getters[k]
		if g then
			return g(self)
		end
		local m = methods[k]
		if m ~= nil then
			return m
		end
		error(("%s is not a valid member of %s"):format(tostring(k), tname), 2)
	end
	local function new(fields)
		local v = setmetatable(fields, mt)
		TYPE[v] = tname
		return v
	end
	return mt, methods, getters, new
end
R.makeType = makeType

-- Vector3 -------------------------------------------------------------
local V3mt, V3m, V3g, V3raw = makeType("Vector3")
local function v3(x, y, z)
	return V3raw({ _x = x or 0, _y = y or 0, _z = z or 0 })
end
R.v3 = v3
local function isV3(v)
	return TYPE[v] == "Vector3"
end
R.isV3 = isV3
V3g.X = function(v) return v._x end
V3g.Y = function(v) return v._y end
V3g.Z = function(v) return v._z end
V3g.x, V3g.y, V3g.z = V3g.X, V3g.Y, V3g.Z
V3g.Magnitude = function(v)
	return math.sqrt(v._x * v._x + v._y * v._y + v._z * v._z)
end
V3g.magnitude = V3g.Magnitude
V3g.Unit = function(v)
	local m = V3g.Magnitude(v)
	return v3(v._x / m, v._y / m, v._z / m)
end
V3g.unit = V3g.Unit
function V3m.Dot(a, b) return a._x * b._x + a._y * b._y + a._z * b._z end
function V3m.Cross(a, b)
	return v3(a._y * b._z - a._z * b._y, a._z * b._x - a._x * b._z, a._x * b._y - a._y * b._x)
end
function V3m.Lerp(a, b, t)
	return v3(a._x + (b._x - a._x) * t, a._y + (b._y - a._y) * t, a._z + (b._z - a._z) * t)
end
V3m.lerp = V3m.Lerp
function V3m.FuzzyEq(a, b, eps)
	eps = eps or 1e-5
	return math.abs(a._x - b._x) <= eps and math.abs(a._y - b._y) <= eps and math.abs(a._z - b._z) <= eps
end
function V3m.Abs(a) return v3(math.abs(a._x), math.abs(a._y), math.abs(a._z)) end
function V3m.Floor(a) return v3(math.floor(a._x), math.floor(a._y), math.floor(a._z)) end
function V3m.Ceil(a) return v3(math.ceil(a._x), math.ceil(a._y), math.ceil(a._z)) end
function V3m.Sign(a) return v3(math.sign(a._x), math.sign(a._y), math.sign(a._z)) end
function V3m.Max(a, b) return v3(math.max(a._x, b._x), math.max(a._y, b._y), math.max(a._z, b._z)) end
function V3m.Min(a, b) return v3(math.min(a._x, b._x), math.min(a._y, b._y), math.min(a._z, b._z)) end
function V3m.Angle(a, b)
	local d = V3m.Dot(a, b) / (V3g.Magnitude(a) * V3g.Magnitude(b))
	return math.acos(math.clamp(d, -1, 1))
end
local function num(x, what)
	if type(x) ~= "number" then
		error(("invalid argument to %s (number expected, got %s)"):format(what, R.typeof(x)), 3)
	end
	return x
end
V3mt.__add = function(a, b)
	if not (isV3(a) and isV3(b)) then error("invalid Vector3 arithmetic", 2) end
	return v3(a._x + b._x, a._y + b._y, a._z + b._z)
end
V3mt.__sub = function(a, b)
	if not (isV3(a) and isV3(b)) then error("invalid Vector3 arithmetic", 2) end
	return v3(a._x - b._x, a._y - b._y, a._z - b._z)
end
V3mt.__mul = function(a, b)
	if type(a) == "number" then a, b = b, a end
	if type(b) == "number" then return v3(a._x * b, a._y * b, a._z * b) end
	if isV3(b) then return v3(a._x * b._x, a._y * b._y, a._z * b._z) end
	error("invalid Vector3 arithmetic", 2)
end
V3mt.__div = function(a, b)
	if type(b) == "number" then return v3(a._x / b, a._y / b, a._z / b) end
	if type(a) == "number" then return v3(a / b._x, a / b._y, a / b._z) end
	return v3(a._x / b._x, a._y / b._y, a._z / b._z)
end
V3mt.__idiv = function(a, b)
	if type(b) == "number" then return v3(a._x // b, a._y // b, a._z // b) end
	return v3(a._x // b._x, a._y // b._y, a._z // b._z)
end
V3mt.__unm = function(a) return v3(-a._x, -a._y, -a._z) end
V3mt.__eq = function(a, b) return a._x == b._x and a._y == b._y and a._z == b._z end
V3mt.__tostring = function(v) return ("%g, %g, %g"):format(v._x, v._y, v._z) end
local Vector3 = {
	new = function(x, y, z)
		return v3(x ~= nil and num(x, "Vector3.new") or 0, y ~= nil and num(y, "Vector3.new") or 0, z ~= nil and num(z, "Vector3.new") or 0)
	end,
	zero = v3(0, 0, 0),
	one = v3(1, 1, 1),
	xAxis = v3(1, 0, 0),
	yAxis = v3(0, 1, 0),
	zAxis = v3(0, 0, 1),
	FromNormalId = function() return v3(0, 1, 0) end,
	FromAxis = function() return v3(0, 1, 0) end,
}
Vector3.min = function(a, b) return V3m.Min(a, b) end
Vector3.max = function(a, b) return V3m.Max(a, b) end
R.Vector3 = Vector3

-- Vector2 -------------------------------------------------------------
local V2mt, V2m, V2g, V2raw = makeType("Vector2")
local function v2(x, y) return V2raw({ _x = x or 0, _y = y or 0 }) end
V2g.X = function(v) return v._x end
V2g.Y = function(v) return v._y end
V2g.Magnitude = function(v) return math.sqrt(v._x * v._x + v._y * v._y) end
V2g.Unit = function(v) local m = V2g.Magnitude(v) return v2(v._x / m, v._y / m) end
function V2m.Dot(a, b) return a._x * b._x + a._y * b._y end
function V2m.Lerp(a, b, t) return v2(a._x + (b._x - a._x) * t, a._y + (b._y - a._y) * t) end
V2mt.__add = function(a, b) return v2(a._x + b._x, a._y + b._y) end
V2mt.__sub = function(a, b) return v2(a._x - b._x, a._y - b._y) end
V2mt.__mul = function(a, b)
	if type(a) == "number" then a, b = b, a end
	if type(b) == "number" then return v2(a._x * b, a._y * b) end
	return v2(a._x * b._x, a._y * b._y)
end
V2mt.__div = function(a, b)
	if type(b) == "number" then return v2(a._x / b, a._y / b) end
	return v2(a._x / b._x, a._y / b._y)
end
V2mt.__unm = function(a) return v2(-a._x, -a._y) end
V2mt.__eq = function(a, b) return a._x == b._x and a._y == b._y end
V2mt.__tostring = function(v) return ("%g, %g"):format(v._x, v._y) end
R.Vector2 = { new = function(x, y) return v2(x or 0, y or 0) end, zero = v2(0, 0), one = v2(1, 1), xAxis = v2(1, 0), yAxis = v2(0, 1) }

-- CFrame --------------------------------------------------------------
-- Stored as position + rotation matrix rows (r00..r22), like Roblox.
local CFmt, CFm, CFg, CFraw = makeType("CFrame")
local function cf(x, y, z, r00, r01, r02, r10, r11, r12, r20, r21, r22)
	return CFraw({
		x = x, y = y, z = z,
		r00 = r00 or 1, r01 = r01 or 0, r02 = r02 or 0,
		r10 = r10 or 0, r11 = r11 or 1, r12 = r12 or 0,
		r20 = r20 or 0, r21 = r21 or 0, r22 = r22 or 1,
	})
end
R.cf = cf
local function isCF(v) return TYPE[v] == "CFrame" end
R.isCF = isCF
local function cfMul(a, b)
	return cf(
		a.r00 * b.x + a.r01 * b.y + a.r02 * b.z + a.x,
		a.r10 * b.x + a.r11 * b.y + a.r12 * b.z + a.y,
		a.r20 * b.x + a.r21 * b.y + a.r22 * b.z + a.z,
		a.r00 * b.r00 + a.r01 * b.r10 + a.r02 * b.r20,
		a.r00 * b.r01 + a.r01 * b.r11 + a.r02 * b.r21,
		a.r00 * b.r02 + a.r01 * b.r12 + a.r02 * b.r22,
		a.r10 * b.r00 + a.r11 * b.r10 + a.r12 * b.r20,
		a.r10 * b.r01 + a.r11 * b.r11 + a.r12 * b.r21,
		a.r10 * b.r02 + a.r11 * b.r12 + a.r12 * b.r22,
		a.r20 * b.r00 + a.r21 * b.r10 + a.r22 * b.r20,
		a.r20 * b.r01 + a.r21 * b.r11 + a.r22 * b.r21,
		a.r20 * b.r02 + a.r21 * b.r12 + a.r22 * b.r22
	)
end
local function cfInverse(a)
	-- rotation is orthonormal: inverse = transpose
	local x = -(a.r00 * a.x + a.r10 * a.y + a.r20 * a.z)
	local y = -(a.r01 * a.x + a.r11 * a.y + a.r21 * a.z)
	local z = -(a.r02 * a.x + a.r12 * a.y + a.r22 * a.z)
	return cf(x, y, z, a.r00, a.r10, a.r20, a.r01, a.r11, a.r21, a.r02, a.r12, a.r22)
end
local function cfPoint(a, p)
	return v3(
		a.r00 * p._x + a.r01 * p._y + a.r02 * p._z + a.x,
		a.r10 * p._x + a.r11 * p._y + a.r12 * p._z + a.y,
		a.r20 * p._x + a.r21 * p._y + a.r22 * p._z + a.z
	)
end
local function cfVector(a, p)
	return v3(
		a.r00 * p._x + a.r01 * p._y + a.r02 * p._z,
		a.r10 * p._x + a.r11 * p._y + a.r12 * p._z,
		a.r20 * p._x + a.r21 * p._y + a.r22 * p._z
	)
end
local function fromRotation(rx, ry, rz, order)
	local function rotX(a) local c, s = math.cos(a), math.sin(a) return cf(0, 0, 0, 1, 0, 0, 0, c, -s, 0, s, c) end
	local function rotY(a) local c, s = math.cos(a), math.sin(a) return cf(0, 0, 0, c, 0, s, 0, 1, 0, -s, 0, c) end
	local function rotZ(a) local c, s = math.cos(a), math.sin(a) return cf(0, 0, 0, c, -s, 0, s, c, 0, 0, 0, 1) end
	if order == "YXZ" then
		return cfMul(cfMul(rotY(ry), rotX(rx)), rotZ(rz))
	end
	return cfMul(cfMul(rotX(rx), rotY(ry)), rotZ(rz))
end
local function lookAt(at, target, up)
	up = up or v3(0, 1, 0)
	local f = target - at
	if f.Magnitude < 1e-9 then
		return cf(at._x, at._y, at._z)
	end
	f = f.Unit
	local r = V3m.Cross(f, up)
	if r.Magnitude < 1e-9 then
		r = v3(1, 0, 0)
	else
		r = r.Unit
	end
	local u = V3m.Cross(r, f)
	-- columns: right, up, back (-look)
	return cf(at._x, at._y, at._z, r._x, u._x, -f._x, r._y, u._y, -f._y, r._z, u._z, -f._z)
end
CFg.Position = function(c) return v3(c.x, c.y, c.z) end
CFg.p = CFg.Position
CFg.X = function(c) return c.x end
CFg.Y = function(c) return c.y end
CFg.Z = function(c) return c.z end
CFg.LookVector = function(c) return v3(-c.r02, -c.r12, -c.r22) end
CFg.lookVector = CFg.LookVector
CFg.RightVector = function(c) return v3(c.r00, c.r10, c.r20) end
CFg.UpVector = function(c) return v3(c.r01, c.r11, c.r21) end
CFg.XVector = function(c) return v3(c.r00, c.r10, c.r20) end
CFg.YVector = function(c) return v3(c.r01, c.r11, c.r21) end
CFg.ZVector = function(c) return v3(c.r02, c.r12, c.r22) end
CFg.Rotation = function(c) return cf(0, 0, 0, c.r00, c.r01, c.r02, c.r10, c.r11, c.r12, c.r20, c.r21, c.r22) end
function CFm.Inverse(c) return cfInverse(c) end
CFm.inverse = CFm.Inverse
function CFm.ToWorldSpace(a, b) return cfMul(a, b) end
function CFm.ToObjectSpace(a, b) return cfMul(cfInverse(a), b) end
CFm.toObjectSpace = CFm.ToObjectSpace
function CFm.PointToWorldSpace(a, p) return cfPoint(a, p) end
function CFm.PointToObjectSpace(a, p) return cfPoint(cfInverse(a), p) end
CFm.pointToObjectSpace = CFm.PointToObjectSpace
CFm.pointToWorldSpace = CFm.PointToWorldSpace
function CFm.VectorToWorldSpace(a, p) return cfVector(a, p) end
function CFm.VectorToObjectSpace(a, p) return cfVector(cfInverse(a), p) end
function CFm.Lerp(a, b, t)
	-- positional lerp; rotation snaps at the midpoint (good enough for server logic)
	local src = if t < 0.5 then a else b
	return cf(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t,
		src.r00, src.r01, src.r02, src.r10, src.r11, src.r12, src.r20, src.r21, src.r22)
end
CFm.lerp = CFm.Lerp
function CFm.GetComponents(c)
	return c.x, c.y, c.z, c.r00, c.r01, c.r02, c.r10, c.r11, c.r12, c.r20, c.r21, c.r22
end
CFm.components = CFm.GetComponents
function CFm.ToEulerAnglesXYZ(c)
	local ry = math.asin(math.clamp(c.r02, -1, 1))
	local rx = math.atan2(-c.r12, c.r22)
	local rz = math.atan2(-c.r01, c.r00)
	return rx, ry, rz
end
function CFm.ToEulerAnglesYXZ(c)
	local rx = math.asin(math.clamp(-c.r12, -1, 1))
	local ry = math.atan2(c.r02, c.r22)
	local rz = math.atan2(c.r10, c.r11)
	return rx, ry, rz
end
CFm.ToOrientation = CFm.ToEulerAnglesYXZ
function CFm.FuzzyEq(a, b, eps)
	eps = eps or 1e-5
	return math.abs(a.x - b.x) <= eps and math.abs(a.y - b.y) <= eps and math.abs(a.z - b.z) <= eps
end
function CFm.Orthonormalize(c) return c end
CFmt.__mul = function(a, b)
	if isCF(b) then return cfMul(a, b) end
	if isV3(b) then return cfPoint(a, b) end
	error("invalid CFrame arithmetic", 2)
end
CFmt.__add = function(a, b)
	return cf(a.x + b._x, a.y + b._y, a.z + b._z, a.r00, a.r01, a.r02, a.r10, a.r11, a.r12, a.r20, a.r21, a.r22)
end
CFmt.__sub = function(a, b)
	return cf(a.x - b._x, a.y - b._y, a.z - b._z, a.r00, a.r01, a.r02, a.r10, a.r11, a.r12, a.r20, a.r21, a.r22)
end
CFmt.__eq = function(a, b)
	return a.x == b.x and a.y == b.y and a.z == b.z and a.r00 == b.r00 and a.r11 == b.r11 and a.r22 == b.r22
		and a.r01 == b.r01 and a.r02 == b.r02 and a.r10 == b.r10 and a.r12 == b.r12 and a.r20 == b.r20 and a.r21 == b.r21
end
CFmt.__tostring = function(c)
	return ("%g, %g, %g, %g, %g, %g, %g, %g, %g, %g, %g, %g"):format(CFm.GetComponents(c))
end
local CFrame = {}
CFrame.identity = cf(0, 0, 0)
function CFrame.new(a, b, c, ...)
	if a == nil then
		return cf(0, 0, 0)
	end
	if isV3(a) then
		if isV3(b) then
			return lookAt(a, b)
		end
		return cf(a._x, a._y, a._z)
	end
	if select("#", ...) >= 9 then
		return cf(a, b, c, ...)
	end
	if select("#", ...) == 4 then
		-- quaternion form: x, y, z, qx, qy, qz, qw
		local qx, qy, qz, qw = ...
		local n = math.sqrt(qx * qx + qy * qy + qz * qz + qw * qw)
		qx, qy, qz, qw = qx / n, qy / n, qz / n, qw / n
		return cf(a, b, c,
			1 - 2 * (qy * qy + qz * qz), 2 * (qx * qy - qz * qw), 2 * (qx * qz + qy * qw),
			2 * (qx * qy + qz * qw), 1 - 2 * (qx * qx + qz * qz), 2 * (qy * qz - qx * qw),
			2 * (qx * qz - qy * qw), 2 * (qy * qz + qx * qw), 1 - 2 * (qx * qx + qy * qy))
	end
	return cf(num(a, "CFrame.new"), num(b or 0, "CFrame.new"), num(c or 0, "CFrame.new"))
end
function CFrame.lookAt(at, target, up) return lookAt(at, target, up) end
function CFrame.lookAlong(at, dir, up) return lookAt(at, at + dir, up) end
function CFrame.fromEulerAnglesXYZ(x, y, z) return fromRotation(x, y, z, "XYZ") end
CFrame.Angles = CFrame.fromEulerAnglesXYZ
function CFrame.fromEulerAnglesYXZ(x, y, z) return fromRotation(x, y, z, "YXZ") end
CFrame.fromOrientation = CFrame.fromEulerAnglesYXZ
function CFrame.fromEulerAngles(x, y, z) return fromRotation(x, y, z, "XYZ") end
function CFrame.fromAxisAngle(axis, angle)
	local u = axis.Unit
	local c, s, t = math.cos(angle), math.sin(angle), 1 - math.cos(angle)
	local x, y, z = u._x, u._y, u._z
	return cf(0, 0, 0,
		t * x * x + c, t * x * y - s * z, t * x * z + s * y,
		t * x * y + s * z, t * y * y + c, t * y * z - s * x,
		t * x * z - s * y, t * y * z + s * x, t * z * z + c)
end
function CFrame.fromMatrix(pos, vx, vy, vz)
	vz = vz or V3m.Cross(vx, vy)
	return cf(pos._x, pos._y, pos._z, vx._x, vy._x, vz._x, vx._y, vy._y, vz._y, vx._z, vy._z, vz._z)
end
R.CFrame = CFrame

-- Color3 --------------------------------------------------------------
local C3mt, C3m, C3g, C3raw = makeType("Color3")
local function c3(r, g, b) return C3raw({ _r = r or 0, _g = g or 0, _b = b or 0 }) end
C3g.R = function(c) return c._r end
C3g.G = function(c) return c._g end
C3g.B = function(c) return c._b end
function C3m.Lerp(a, b, t) return c3(a._r + (b._r - a._r) * t, a._g + (b._g - a._g) * t, a._b + (b._b - a._b) * t) end
function C3m.ToHSV(c) return 0, 0, math.max(c._r, c._g, c._b) end
function C3m.ToHex(c)
	return ("%02x%02x%02x"):format(math.floor(c._r * 255 + 0.5), math.floor(c._g * 255 + 0.5), math.floor(c._b * 255 + 0.5))
end
C3mt.__eq = function(a, b) return a._r == b._r and a._g == b._g and a._b == b._b end
C3mt.__tostring = function(c) return ("%g, %g, %g"):format(c._r, c._g, c._b) end
R.c3 = c3
R.Color3 = {
	new = function(r, g, b) return c3(r or 0, g or 0, b or 0) end,
	fromRGB = function(r, g, b) return c3((r or 0) / 255, (g or 0) / 255, (b or 0) / 255) end,
	fromHSV = function(h, s, v)
		local i = math.floor(h * 6)
		local f = h * 6 - i
		local p, q, t = v * (1 - s), v * (1 - f * s), v * (1 - (1 - f) * s)
		local m = i % 6
		if m == 0 then return c3(v, t, p) elseif m == 1 then return c3(q, v, p) elseif m == 2 then return c3(p, v, t)
		elseif m == 3 then return c3(p, q, v) elseif m == 4 then return c3(t, p, v) end
		return c3(v, p, q)
	end,
	fromHex = function(h)
		h = tostring(h):gsub("#", "")
		return c3((tonumber(h:sub(1, 2), 16) or 0) / 255, (tonumber(h:sub(3, 4), 16) or 0) / 255, (tonumber(h:sub(5, 6), 16) or 0) / 255)
	end,
	toHSV = function(c) return C3m.ToHSV(c) end,
}

-- Small value types: UDim, UDim2, NumberRange, Rect, Ray, TweenInfo... -----------
local function simpleType(tname, fields, ctor)
	local mt, methods, getters, raw = makeType(tname)
	for i, f in fields do
		getters[f] = function(v) return v[i] end
	end
	mt.__eq = function(a, b)
		for i = 1, #fields do
			if a[i] ~= b[i] then return false end
		end
		return true
	end
	mt.__tostring = function(v)
		local parts = {}
		for i = 1, #fields do parts[i] = tostring(v[i]) end
		return table.concat(parts, ", ")
	end
	local function new(...)
		local t = table.pack(...)
		t.n = nil
		return raw(t)
	end
	return new, methods, getters, mt
end
R.simpleType = simpleType

local udim = simpleType("UDim", { "Scale", "Offset" })
R.UDim = { new = function(s, o) return udim(s or 0, o or 0) end }
local udim2, udim2m, udim2g, udim2mt = simpleType("UDim2", { "_xs", "_xo", "_ys", "_yo" })
udim2g.X = function(v) return udim(v[1], v[2]) end
udim2g.Y = function(v) return udim(v[3], v[4]) end
udim2g.Width = udim2g.X
udim2g.Height = udim2g.Y
function udim2m.Lerp(a, b, t)
	return udim2(a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t, a[3] + (b[3] - a[3]) * t, a[4] + (b[4] - a[4]) * t)
end
udim2mt.__add = function(a, b) return udim2(a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]) end
udim2mt.__sub = function(a, b) return udim2(a[1] - b[1], a[2] - b[2], a[3] - b[3], a[4] - b[4]) end
R.UDim2 = {
	new = function(xs, xo, ys, yo)
		if TYPE[xs] == "UDim" then
			return udim2(xs[1], xs[2], xo[1], xo[2])
		end
		return udim2(xs or 0, xo or 0, ys or 0, yo or 0)
	end,
	fromScale = function(x, y) return udim2(x or 0, 0, y or 0, 0) end,
	fromOffset = function(x, y) return udim2(0, x or 0, 0, y or 0) end,
}
local numberRange = simpleType("NumberRange", { "Min", "Max" })
R.NumberRange = { new = function(a, b) return numberRange(a or 0, b or a or 0) end }
local tweenInfo = simpleType("TweenInfo", { "Time", "EasingStyle", "EasingDirection", "RepeatCount", "Reverses", "DelayTime" })
R.TweenInfo = { new = function(t, ...) return tweenInfo(t or 1, ...) end }
local rect = simpleType("Rect", { "_a", "_b", "_c", "_d" })
R.Rect = { new = function(...) return rect(...) end }
local ray, raym, rayg = simpleType("Ray", { "Origin", "Direction" })
rayg.Unit = function(r) return ray(r[1], r[2].Unit) end
function raym.ClosestPoint(r, p) return r[1] end
function raym.Distance(r, p) return (p - r[1]).Magnitude end
R.Ray = { new = function(o, d) return ray(o or v3(), d or v3()) end }
local region3, region3m, region3g = simpleType("Region3", { "_min", "_max" })
region3g.CFrame = function(r) return CFrame.new((r[1] + r[2]) / 2) end
region3g.Size = function(r) return r[2] - r[1] end
R.Region3 = { new = function(a, b) return region3(a or v3(), b or v3()) end }
local function seqType(tname)
	local mtn, mm, mg = simpleType(tname, { "Keypoints" })
	return { new = function(a, b) return mtn(if type(a) == "table" and TYPE[a] == nil then a else { a, b }) end }
end
R.NumberSequence = seqType("NumberSequence")
R.ColorSequence = seqType("ColorSequence")
local kp = simpleType("NumberSequenceKeypoint", { "Time", "Value", "Envelope" })
R.NumberSequenceKeypoint = { new = function(...) return kp(...) end }
local ckp = simpleType("ColorSequenceKeypoint", { "Time", "Value" })
R.ColorSequenceKeypoint = { new = function(...) return ckp(...) end }
local phys = simpleType("PhysicalProperties", { "Density", "Friction", "Elasticity", "FrictionWeight", "ElasticityWeight" })
R.PhysicalProperties = { new = function(...) return phys(...) end }
local font = simpleType("Font", { "Family", "Weight", "Style" })
R.Font = { new = function(...) return font(...) end, fromEnum = function(e) return font(tostring(e)) end, fromName = function(n) return font(n) end, fromId = function(i) return font(tostring(i)) end }
local brick, brickm, brickg = simpleType("BrickColor", { "Name" })
brickg.Color = function() return c3(0.6, 0.6, 0.6) end
brickg.Number = function() return 194 end
R.BrickColor = setmetatable({ new = function(n) return brick(tostring(n or "Medium stone grey")) end, random = function() return brick("Medium stone grey") end }, {
	__index = function(_, k) return function() return brick(k) end end,
})
local catalogSearch = simpleType("CatalogSearchParams", {})
R.CatalogSearchParams = { new = function() return catalogSearch() end }

-- Random --------------------------------------------------------------
local RNmt, RNm, RNg, RNraw = makeType("Random")
R.Random = {
	new = function(seed)
		local g = newPrng(if type(seed) == "number" then seed else seedStream.next())
		return RNraw({ _g = g })
	end,
}
function RNm.NextNumber(r, a, b)
	local f = r._g.float()
	if a == nil then return f end
	return a + (b - a) * f
end
function RNm.NextInteger(r, a, b)
	a, b = math.floor(a), math.floor(b)
	if b < a then error("invalid argument #2 to 'NextInteger' (interval is empty)", 2) end
	return a + math.floor(r._g.float() * (b - a + 1))
end
function RNm.NextUnitVector(r) return v3(r._g.float() - 0.5, r._g.float() - 0.5, r._g.float() - 0.5).Unit end
function RNm.Shuffle(r, t)
	for i = #t, 2, -1 do
		local j = 1 + math.floor(r._g.float() * i)
		t[i], t[j] = t[j], t[i]
	end
end
function RNm.Clone(r) return RNraw({ _g = newPrng(r._g.next()) }) end

-- math.random replacement, seeded by the host
local mathRng = newPrng(seedStream.next())
R.mathRandom = function(a, b)
	local f = mathRng.float()
	if a == nil then
		return f
	end
	if b == nil then
		a, b = 1, a
	end
	a, b = math.floor(a), math.floor(b)
	if b < a then
		error("bad argument #2 to 'random' (interval is empty)", 2)
	end
	return a + math.floor(f * (b - a + 1))
end
R.mathRandomseed = function(s) mathRng = newPrng(s) end

-- Enum ----------------------------------------------------------------
local EImt, EIm, EIg, EIraw = makeType("EnumItem")
EImt.__tostring = function(e) return "Enum." .. e._type .. "." .. e._name end
EIg.Name = function(e) return e._name end
EIg.Value = function(e) return e._value end
EIg.EnumType = function(e) return R.Enum[e._type] end
function EIm.IsA(e, n) return e._type == n end
local knownValues = {
	ProductPurchaseDecision = { NotProcessedYet = 0, PurchaseGranted = 1 },
	HumanoidStateType = { Dead = 15 },
	InfoType = { Asset = 1, Product = 3, GamePass = 2, Subscription = 4, Bundle = 5 },
}
local enumTypes = {}
local ETmt = { __metatable = "The metatable is locked" }
ETmt.__index = function(t, k)
	if k == "GetEnumItems" then
		return function(self)
			local out = {}
			for _, item in rawget(self, "_items") do
				out[#out + 1] = item
			end
			return out
		end
	end
	if k == "FromName" then
		return function(self, n) return self[n] end
	end
	if k == "FromValue" then
		return function(self, v)
			for _, item in rawget(self, "_items") do
				if item._value == v then return item end
			end
			return nil
		end
	end
	local items = rawget(t, "_items")
	local item = items[k]
	if not item then
		local name = rawget(t, "_name")
		local known = knownValues[name]
		local value = if known and known[k] then known[k] else rawget(t, "_n")
		rawset(t, "_n", rawget(t, "_n") + 1)
		item = EIraw({ _type = name, _name = k, _value = value })
		items[k] = item
	end
	return item
end
ETmt.__newindex = function() error("Enum cannot be modified", 2) end
ETmt.__tostring = function(t) return rawget(t, "_name") end
R.Enum = setmetatable({}, {
	__metatable = "The metatable is locked",
	__index = function(_, k)
		local et = enumTypes[k]
		if not et then
			et = setmetatable({ _name = k, _items = {}, _n = 0 }, ETmt)
			TYPE[et] = "Enum"
			enumTypes[k] = et
		end
		return et
	end,
	__newindex = function() error("Enum cannot be modified", 2) end,
})
TYPE[R.Enum] = "Enums"

-- DateTime ------------------------------------------------------------
R.EPOCH = 1765000000 -- virtual start time (unix seconds)
local DTmt, DTm, DTg, DTraw = makeType("DateTime")
DTg.UnixTimestamp = function(d) return math.floor(d._ms / 1000) end
DTg.UnixTimestampMillis = function(d) return d._ms end
function DTm.ToIsoDate(d) return os.date("!%Y-%m-%dT%H:%M:%SZ", math.floor(d._ms / 1000)) end
function DTm.ToUniversalTime(d) return os.date("!*t", math.floor(d._ms / 1000)) end
DTm.ToLocalTime = DTm.ToUniversalTime
function DTm.FormatUniversalTime(d) return DTm.ToIsoDate(d) end
DTm.FormatLocalTime = DTm.FormatUniversalTime
R.DateTime = {
	now = function() return DTraw({ _ms = math.floor((R.EPOCH + S.now) * 1000) }) end,
	fromUnixTimestamp = function(s) return DTraw({ _ms = math.floor(s * 1000) }) end,
	fromUnixTimestampMillis = function(ms) return DTraw({ _ms = ms }) end,
	fromIsoDate = function() return DTraw({ _ms = R.EPOCH * 1000 }) end,
	fromUniversalTime = function() return DTraw({ _ms = R.EPOCH * 1000 }) end,
}

return R
