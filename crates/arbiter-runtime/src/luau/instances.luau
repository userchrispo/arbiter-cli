-- Arbiter runtime: Instances. Instances are newproxy userdata (so type() says
-- "userdata" as on Roblox and rawget/rawset fail), with their state kept in a weak
-- table. The place's own instance tree lives in Rust and is materialized lazily, one
-- child list at a time, so a 70k-instance map costs nothing until a script walks it.

local R = ...
local host, TYPE, task = R.host, R.TYPE, R.task
local v3, cf = R.v3, R.cf

local ST = setmetatable({}, { __mode = "k" }) -- proxy -> state
R.ST = ST

---------------------------------------------------------------------------- classes

-- class -> superclass (Instance is the root). Unlisted classes inherit Instance.
-- Once game code runs, the class tables no longer change, so lookups are cached per
-- (table, class, key). `false` caches a miss.
local LOOKUP_CACHE = setmetatable({}, { __mode = "k" })
local SUPER = {
	PVInstance = "Instance",
	BasePart = "PVInstance",
	Part = "FormFactorPart", FormFactorPart = "BasePart", WedgePart = "FormFactorPart", CornerWedgePart = "BasePart",
	MeshPart = "TriangleMeshPart", TriangleMeshPart = "BasePart", UnionOperation = "PartOperation",
	PartOperation = "TriangleMeshPart", NegateOperation = "PartOperation", IntersectOperation = "PartOperation",
	TrussPart = "BasePart", SpawnLocation = "Part", Seat = "Part", VehicleSeat = "BasePart", Terrain = "BasePart",
	Model = "PVInstance", WorldRoot = "Model", Workspace = "WorldRoot", Actor = "Model", Tool = "BackpackItem",
	BackpackItem = "Instance", Accessory = "Accoutrement", Accoutrement = "Instance", Hat = "Accoutrement",
	ValueBase = "Instance", IntValue = "ValueBase", NumberValue = "ValueBase", StringValue = "ValueBase",
	BoolValue = "ValueBase", ObjectValue = "ValueBase", CFrameValue = "ValueBase", Vector3Value = "ValueBase",
	Color3Value = "ValueBase", BrickColorValue = "ValueBase", RayValue = "ValueBase", IntConstrainedValue = "ValueBase",
	DoubleConstrainedValue = "ValueBase",
	LuaSourceContainer = "Instance", BaseScript = "LuaSourceContainer", Script = "BaseScript",
	LocalScript = "Script", ModuleScript = "LuaSourceContainer",
	BaseRemoteEvent = "Instance", RemoteEvent = "BaseRemoteEvent", UnreliableRemoteEvent = "BaseRemoteEvent",
	RemoteFunction = "Instance", BindableEvent = "Instance", BindableFunction = "Instance",
	GuiBase = "Instance", GuiBase2d = "GuiBase", GuiObject = "GuiBase2d", Frame = "GuiObject", TextLabel = "GuiObject",
	TextButton = "GuiButton", GuiButton = "GuiObject", ImageButton = "GuiButton", ImageLabel = "GuiObject",
	TextBox = "GuiObject", ScrollingFrame = "GuiObject", LayerCollector = "GuiBase2d", ScreenGui = "LayerCollector",
	BillboardGui = "LayerCollector", SurfaceGui = "LayerCollector",
	Humanoid = "Instance", Player = "Instance", Folder = "Instance", Configuration = "Instance",
	Attachment = "Instance", Bone = "Attachment", JointInstance = "Instance", Weld = "JointInstance",
	Motor6D = "Motor", Motor = "JointInstance", WeldConstraint = "Instance", Constraint = "Instance",
	Light = "Instance", PointLight = "Light", SpotLight = "Light", SurfaceLight = "Light",
	ParticleEmitter = "Instance", Sound = "Instance", Decal = "FaceInstance", Texture = "Decal", FaceInstance = "Instance",
	ProximityPrompt = "Instance", ClickDetector = "Instance", DragDetector = "ClickDetector",
	Animation = "Instance", Animator = "Instance", AnimationTrack = "Instance",
	DataModel = "ServiceProvider", ServiceProvider = "Instance",
}
local SERVICE_CLASSES = {
	Players = true, ReplicatedStorage = true, ReplicatedFirst = true, ServerScriptService = true, ServerStorage = true,
	Workspace = true, Lighting = true, StarterGui = true, StarterPack = true, StarterPlayer = true, SoundService = true,
	Teams = true, Chat = true, TextChatService = true, RunService = true, DataStoreService = true,
	MarketplaceService = true, MessagingService = true, MemoryStoreService = true, HttpService = true,
	TweenService = true, CollectionService = true, Debris = true, TextService = true, PolicyService = true,
	BadgeService = true, TeleportService = true, InsertService = true, PhysicsService = true, GroupService = true,
	SocialService = true, ContentProvider = true, AnalyticsService = true, LocalizationService = true,
	PathfindingService = true, UserInputService = true, ProximityPromptService = true, ScriptContext = true,
	LogService = true, GamePassService = true, AssetService = true, AvatarEditorService = true,
	ExperienceNotificationService = true, VoiceChatService = true, TestService = true, Stats = true,
	ContextActionService = true, GuiService = true, StarterPlayerScripts = false, MaterialService = true,
	GeometryService = true, AdService = true, OpenCloudService = true, ServerScriptStorage = true,
	ChangeHistoryService = true, Selection = true, StudioService = true, KeyframeSequenceProvider = true,
	CaptureService = true, HapticService = true, VRService = true, NotificationService = true,
}
R.SERVICE_CLASSES = SERVICE_CLASSES

local function isA(class, target)
	if target == "Instance" then
		return true
	end
	local c = class
	local guard = 0
	while c do
		if c == target then
			return true
		end
		c = SUPER[c]
		guard += 1
		if guard > 20 then
			break
		end
	end
	return false
end
R.isA = isA
function R.addSuper(class, super)
	table.clear(LOOKUP_CACHE)
	SUPER[class] = super
end

-- per-class tables, looked up along the superclass chain
local METHODS, GETTERS, SETTERS, DEFAULTS, EVENTS, INIT = {}, {}, {}, {}, {}, {}
R.METHODS, R.GETTERS, R.SETTERS, R.DEFAULTS, R.EVENTS, R.INIT = METHODS, GETTERS, SETTERS, DEFAULTS, EVENTS, INIT
local function cls(name)
	table.clear(LOOKUP_CACHE)
	METHODS[name] = METHODS[name] or {}
	GETTERS[name] = GETTERS[name] or {}
	SETTERS[name] = SETTERS[name] or {}
	DEFAULTS[name] = DEFAULTS[name] or {}
	EVENTS[name] = EVENTS[name] or {}
	return METHODS[name], GETTERS[name], SETTERS[name], DEFAULTS[name], EVENTS[name]
end
R.cls = cls

local function chainLookupRaw(tbl, class, k)
	local c = class
	local guard = 0
	while c do
		local t = tbl[c]
		if t then
			local v = t[k]
			if v ~= nil then
				return v
			end
		end
		c = SUPER[c] or (c ~= "Instance" and "Instance" or nil)
		guard += 1
		if guard > 20 then
			break
		end
	end
	return nil
end

local function chainLookup(tbl, class, k)
	if not R.lookupsFrozen then
		return chainLookupRaw(tbl, class, k)
	end
	local byClass = LOOKUP_CACHE[tbl]
	if not byClass then
		byClass = {}
		LOOKUP_CACHE[tbl] = byClass
	end
	local byKey = byClass[class]
	if not byKey then
		byKey = {}
		byClass[class] = byKey
	end
	local v = byKey[k]
	if v == nil then
		v = chainLookupRaw(tbl, class, k)
		if v == nil then
			byKey[k] = false
		else
			byKey[k] = v
		end
		return v
	end
	if v == false then
		return nil
	end
	return v
end

---------------------------------------------------------------------------- core state

local proxyOf -- forward
local nextUid = 0

local function mt_index(self, k)
	local s = ST[self]
	local class = s.ClassName
	if k == "Name" then return s.Name end
	if k == "Parent" then return s.Parent end
	if k == "ClassName" then return class end
	local g = chainLookup(GETTERS, class, k)
	if g then
		return g(self, s)
	end
	local p = s.props[k]
	if p ~= nil then
		return p
	end
	local m = chainLookup(METHODS, class, k)
	if m ~= nil then
		return m
	end
	if chainLookup(EVENTS, class, k) then
		return R.signalOf(self, k)
	end
	local d = chainLookup(DEFAULTS, class, k)
	if d ~= nil then
		if type(d) == "function" then
			d = d(self, s)
		end
		return d
	end
	local child = R.findChild(self, k)
	if child then
		return child
	end
	host.unmodelled(class, tostring(k))
	if s.service then
		-- unknown service method: a stub that records and returns nil
		return function() return nil end
	end
	return nil
end

local function mt_newindex(self, k, v)
	local s = ST[self]
	if k == "Parent" then
		R.setParent(self, v)
		return
	end
	if k == "Name" then
		v = tostring(v)
		if s.Name ~= v then
			s.Name = v
			R.propChanged(self, "Name")
		end
		return
	end
	if k == "ClassName" then
		error("Unable to assign property ClassName. Property is read only", 2)
	end
	local setter = chainLookup(SETTERS, s.ClassName, k)
	if setter then
		setter(self, s, v)
		return
	end
	if chainLookup(METHODS, s.ClassName, k) ~= nil or chainLookup(EVENTS, s.ClassName, k) then
		error(("%s cannot be assigned to"):format(tostring(k)), 2)
	end
	if s.props[k] ~= v then
		s.props[k] = v
		R.propChanged(self, k)
	end
end

local function mt_tostring(self)
	return ST[self].Name
end

local function newInstance(class, name, sid)
	local p = newproxy(true)
	local mt = getmetatable(p)
	mt.__index = mt_index
	mt.__newindex = mt_newindex
	mt.__tostring = mt_tostring
	mt.__metatable = "The metatable is locked"
	nextUid += 1
	local s = {
		ClassName = class,
		Name = name or class,
		Parent = nil,
		kids = if sid then nil else {},
		sid = sid,
		props = {},
		attrs = {},
		sigs = nil,
		tags = nil,
		uid = nextUid,
		service = SERVICE_CLASSES[class] == true,
	}
	ST[p] = s
	TYPE[p] = "Instance"
	local init = INIT[class]
	if init then
		init(p, s)
	end
	return p, s
end
R.newInstance = newInstance

function R.isInstance(v)
	return TYPE[v] == "Instance" and ST[v] ~= nil
end

---------------------------------------------------------------------------- static tree

local function decode(v)
	if type(v) ~= "table" then
		return v
	end
	local t = v.__t
	if t == "Vector3" then return v3(v[1], v[2], v[3]) end
	if t == "Vector2" then return R.Vector2.new(v[1], v[2]) end
	if t == "CFrame" then return cf(v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12]) end
	if t == "Color3" then return R.c3(v[1], v[2], v[3]) end
	if t == "UDim2" then return R.UDim2.new(v[1], v[2], v[3], v[4]) end
	if t == "UDim" then return R.UDim.new(v[1], v[2]) end
	if t == "NumberRange" then return R.NumberRange.new(v[1], v[2]) end
	if t == "Ref" then return { __ref = v[1] } end
	if t == "Enum" then return R.Enum[v[1]][v[2]] end
	return nil
end
R.decode = decode

local bySid = {} -- static id -> proxy (strong: the tree owns them)
R.bySid = bySid

-- Static properties load on first read: props tables of static nodes fetch from the
-- host, and only for names some node in the place actually has.
local PROP_NAMES = host.prop_names(nil)
local lazySid = setmetatable({}, { __mode = "k" })
local LAZY = {
	__index = function(t, k)
		if not PROP_NAMES[k] then
			return nil
		end
		local sid = lazySid[t]
		if sid == nil then
			return nil
		end
		local d = decode(host.prop(sid, k))
		if d ~= nil then
			rawset(t, k, d)
		end
		return d
	end,
}

-- Reads every static property into the table (before iterating it).
function R.loadProps(s)
	local t = s.props
	local sid = lazySid[t]
	if sid == nil then
		return t
	end
	for _, k in host.prop_names(sid) do
		if rawget(t, k) == nil then
			local d = decode(host.prop(sid, k))
			if d ~= nil then
				rawset(t, k, d)
			end
		end
	end
	lazySid[t] = nil
	setmetatable(t, nil)
	return t
end

local function fromStatic(sid, parent)
	local info = host.node(sid)
	local p, s = newInstance(info.class, info.name, sid)
	s.Parent = parent
	local props = s.props
	if next(props) == nil then
		setmetatable(props, LAZY)
		lazySid[props] = sid
	else
		-- INIT set defaults: static values still win over them.
		for _, k in host.prop_names(sid) do
			local d = decode(host.prop(sid, k))
			if d ~= nil then
				props[k] = d
			end
		end
	end
	if info.attrs then
		for k, v in info.attrs do
			local d = decode(v)
			if d ~= nil then
				s.attrs[k] = d
			end
		end
	end
	if info.tags then
		s.tags = {}
		for _, t in info.tags do
			s.tags[t] = true
		end
	end
	s.script = info.script
	bySid[sid] = p
	return p
end

R.fromStatic = fromStatic

local function kidsOf(proxy)
	local s = ST[proxy]
	if s.kids == nil then
		local kids = {}
		s.kids = kids
		if s.sid then
			for _, cid in host.children(s.sid) do
				kids[#kids + 1] = fromStatic(cid, proxy)
			end
		end
	end
	return s.kids
end
R.kidsOf = kidsOf

-- Materializes the chain of static ids from the root down to `sid`.
function R.bySidPath(path)
	local cur = R.game
	for i = 2, #path do
		local sid = path[i]
		if bySid[sid] then
			cur = bySid[sid]
		else
			kidsOf(cur)
			cur = bySid[sid]
			if not cur then
				return nil
			end
		end
	end
	return cur
end

function R.findChild(parent, name)
	for _, c in kidsOf(parent) do
		if ST[c].Name == name then
			return c
		end
	end
	return nil
end

---------------------------------------------------------------------------- signals per instance

function R.signalOf(self, name)
	local s = ST[self]
	s.sigs = s.sigs or {}
	local sig = s.sigs[name]
	if not sig then
		local hook = R.signalHooks[name]
		sig = R.newSignal(name, hook and hook(self, s) or nil)
		s.sigs[name] = sig
	end
	return sig
end
R.signalHooks = {} -- event name -> function(self, state) -> signal opts (capture handlers)

local function fireIf(self, name, ...)
	local s = ST[self]
	local sig = s.sigs and s.sigs[name]
	if sig then
		sig:_fire(...)
	end
end
R.fireIf = fireIf

function R.propChanged(self, k)
	local s = ST[self]
	if not s.sigs then
		return
	end
	local ps = s.sigs["prop:" .. k]
	if ps then
		ps:_fire()
	end
	if isA(s.ClassName, "ValueBase") then
		if k == "Value" then
			fireIf(self, "Changed", s.props.Value)
		end
	else
		fireIf(self, "Changed", k)
	end
end

---------------------------------------------------------------------------- parenting

local function isAncestor(a, b) -- is a an ancestor of b
	local p = ST[b].Parent
	while p do
		if p == a then
			return true
		end
		p = ST[p].Parent
	end
	return false
end

local function eachDescendant(root, fn)
	for _, c in kidsOf(root) do
		fn(c)
		eachDescendant(c, fn)
	end
end
R.eachDescendant = eachDescendant

function R.setParent(self, newParent)
	local s = ST[self]
	if s.locked then
		error(("The Parent property of %s is locked, current parent: NULL, new parent %s"):format(s.Name, tostring(newParent)), 3)
	end
	if newParent ~= nil and not R.isInstance(newParent) then
		error("Invalid value for Parent (Instance expected)", 3)
	end
	if newParent == self or (newParent and isAncestor(self, newParent)) then
		error(("Attempt to set parent of %s to %s would result in circular reference"):format(s.Name, tostring(newParent)), 3)
	end
	local old = s.Parent
	if old == newParent then
		return
	end
	if old then
		local ok = ST[old].kids
		if ok then
			for i, c in ok do
				if c == self then
					table.remove(ok, i)
					break
				end
			end
		end
		fireIf(old, "ChildRemoved", self)
		local a = old
		while a do
			fireIf(a, "DescendantRemoving", self)
			a = ST[a].Parent
		end
	end
	s.Parent = newParent
	if newParent then
		local nk = kidsOf(newParent)
		nk[#nk + 1] = self
		fireIf(newParent, "ChildAdded", self)
		local a = newParent
		while a do
			fireIf(a, "DescendantAdded", self)
			a = ST[a].Parent
		end
	end
	R.propChanged(self, "Parent")
	fireIf(self, "AncestryChanged", self, newParent)
	if R.onReparent then
		R.onReparent(self, s, old, newParent)
	end
end

---------------------------------------------------------------------------- Instance methods

local IM = cls("Instance")
local _, IG, _, ID, IE = cls("Instance")
for _, e in { "Changed", "ChildAdded", "ChildRemoved", "DescendantAdded", "DescendantRemoving", "AncestryChanged", "Destroying", "AttributeChanged" } do
	IE[e] = true
end
ID.Archivable = true

function IM.GetChildren(self)
	return table.clone(kidsOf(self))
end
IM.getChildren = IM.GetChildren
IM.children = IM.GetChildren
function IM.GetDescendants(self)
	local out = {}
	eachDescendant(self, function(c) out[#out + 1] = c end)
	return out
end
function IM.FindFirstChild(self, name, recursive)
	if name == nil then
		error("Argument 1 missing or nil", 2)
	end
	name = tostring(name)
	if recursive then
		local found
		local function walk(p)
			for _, c in kidsOf(p) do
				if ST[c].Name == name then
					found = c
					return true
				end
				if walk(c) then
					return true
				end
			end
			return false
		end
		walk(self)
		return found
	end
	return R.findChild(self, name)
end
IM.findFirstChild = IM.FindFirstChild
function IM.FindFirstChildOfClass(self, class)
	for _, c in kidsOf(self) do
		if ST[c].ClassName == class then return c end
	end
	return nil
end
function IM.FindFirstChildWhichIsA(self, class, recursive)
	if recursive then
		local found
		eachDescendant(self, function(c)
			if not found and isA(ST[c].ClassName, class) then found = c end
		end)
		return found
	end
	for _, c in kidsOf(self) do
		if isA(ST[c].ClassName, class) then return c end
	end
	return nil
end
function IM.FindFirstAncestor(self, name)
	local p = ST[self].Parent
	while p do
		if ST[p].Name == name then return p end
		p = ST[p].Parent
	end
	return nil
end
function IM.FindFirstAncestorOfClass(self, class)
	local p = ST[self].Parent
	while p do
		if ST[p].ClassName == class then return p end
		p = ST[p].Parent
	end
	return nil
end
function IM.FindFirstAncestorWhichIsA(self, class)
	local p = ST[self].Parent
	while p do
		if isA(ST[p].ClassName, class) then return p end
		p = ST[p].Parent
	end
	return nil
end
function IM.FindFirstDescendant(self, name)
	return IM.FindFirstChild(self, name, true)
end
function IM.WaitForChild(self, name, timeout)
	local c = R.findChild(self, name)
	if c then
		return c
	end
	local co = coroutine.running()
	local done = false
	local conn
	conn = R.signalOf(self, "ChildAdded"):Connect(function(child)
		if not done and ST[child].Name == name then
			done = true
			conn:Disconnect()
			R.resume(co, child)
		end
	end)
	local t = tonumber(timeout)
	if t then
		task.delay(t, function()
			if not done then
				done = true
				conn:Disconnect()
				R.resume(co, nil)
			end
		end)
	else
		task.delay(5, function()
			if not done then
				host.note(("Infinite yield possible on '%s:WaitForChild(\"%s\")'"):format(IM.GetFullName(self), tostring(name)))
			end
		end)
	end
	return coroutine.yield()
end
IM.waitForChild = IM.WaitForChild
function IM.IsA(self, class)
	return isA(ST[self].ClassName, class)
end
IM.isA = IM.IsA
function IM.IsDescendantOf(self, other)
	if other == nil then return false end
	return isAncestor(other, self)
end
function IM.IsAncestorOf(self, other)
	if other == nil then return false end
	return isAncestor(self, other)
end
function IM.GetFullName(self)
	local parts = {}
	local p = self
	while p and p ~= R.game do
		table.insert(parts, 1, ST[p].Name)
		p = ST[p].Parent
	end
	return table.concat(parts, ".")
end
function IM.ClearAllChildren(self)
	for _, c in table.clone(kidsOf(self)) do
		IM.Destroy(c)
	end
end
function IM.Destroy(self)
	local s = ST[self]
	if s.destroyed then
		return
	end
	fireIf(self, "Destroying")
	for _, c in table.clone(kidsOf(self)) do
		IM.Destroy(c)
	end
	if s.Parent then
		R.setParent(self, nil)
	end
	s.locked = true
	s.destroyed = true
	if s.sigs then
		for _, sig in s.sigs do
			for _, c in table.clone(sig._conns) do
				c:Disconnect()
			end
		end
	end
end
IM.destroy = IM.Destroy
IM.Remove = function(self) R.setParent(self, nil) end
function IM.Clone(self)
	local s = ST[self]
	if s.props.Archivable == false then
		return nil
	end
	local p, ns = newInstance(s.ClassName, s.Name)
	for k, v in R.loadProps(s) do ns.props[k] = v end
	for k, v in s.attrs do ns.attrs[k] = v end
	if s.tags then
		ns.tags = table.clone(s.tags)
	end
	ns.script = s.script
	ns.callbacks = nil
	for _, c in kidsOf(self) do
		local cc = IM.Clone(c)
		if cc then
			ST[cc].Parent = p
			ns.kids[#ns.kids + 1] = cc
		end
	end
	return p
end
IM.clone = IM.Clone

local ATTR_TYPES = {
	boolean = true, number = true, string = true, UDim = true, UDim2 = true, BrickColor = true, Color3 = true,
	Vector2 = true, Vector3 = true, CFrame = true, NumberSequence = true, ColorSequence = true, NumberRange = true,
	Rect = true, Font = true, EnumItem = true,
}
function IM.GetAttribute(self, name)
	return ST[self].attrs[name]
end
function IM.GetAttributes(self)
	return table.clone(ST[self].attrs)
end
function IM.SetAttribute(self, name, value)
	if type(name) ~= "string" then
		error("Attribute name must be a string", 2)
	end
	if #name > 100 or not name:match("^[%w_]+$") or name:sub(1, 3) == "RBX" then
		error(("Attribute name '%s' is invalid"):format(name), 2)
	end
	if value ~= nil and not ATTR_TYPES[R.typeof(value)] then
		error(("%s is not a supported attribute type"):format(R.typeof(value)), 2)
	end
	local s = ST[self]
	local old = s.attrs[name]
	s.attrs[name] = value
	-- NaN ~= NaN, so a NaN write always counts as a change (as on Roblox)
	if old ~= value then
		if s.sigs then
			local sig = s.sigs["attr:" .. name]
			if sig then
				sig:_fire()
			end
			fireIf(self, "AttributeChanged", name)
		end
		if R.onAttribute then
			R.onAttribute(self, s, name, old, value)
		end
	end
end
function IM.GetAttributeChangedSignal(self, name)
	return R.signalOf(self, "attr:" .. tostring(name))
end
function IM.GetPropertyChangedSignal(self, name)
	return R.signalOf(self, "prop:" .. tostring(name))
end
function IM.AddTag(self, tag)
	local s = ST[self]
	s.tags = s.tags or {}
	if not s.tags[tag] then
		s.tags[tag] = true
		if R.onTag then R.onTag(self, tag, true) end
	end
end
function IM.RemoveTag(self, tag)
	local s = ST[self]
	if s.tags and s.tags[tag] then
		s.tags[tag] = nil
		if R.onTag then R.onTag(self, tag, false) end
	end
end
function IM.HasTag(self, tag)
	local s = ST[self]
	return s.tags ~= nil and s.tags[tag] == true
end
function IM.GetTags(self)
	local out = {}
	for t in ST[self].tags or {} do out[#out + 1] = t end
	table.sort(out)
	return out
end
function IM.GetDebugId(self) return tostring(ST[self].uid) end
function IM.GetActor() return nil end
function IM.QueryDescendants(self, _) return IM.GetDescendants(self) end
function IM.GetStyled(self, k) return self[k] end

---------------------------------------------------------------------------- Instance.new

local function createInstance(class, parent)
	if type(class) ~= "string" then
		error("invalid argument #1 to 'new' (string expected)", 2)
	end
	if SERVICE_CLASSES[class] or class == "DataModel" or class == "Player" then
		error(("Unable to create an Instance of type \"%s\""):format(class), 2)
	end
	local p = newInstance(class, class)
	if parent ~= nil then
		R.setParent(p, parent)
	end
	return p
end

R.Instance = {
	new = createInstance,
	fromExisting = function(i) return IM.Clone(i) end,
}

return R
