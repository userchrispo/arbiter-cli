-- Arbiter runtime: class behaviour and services. Everything a server script touches
-- that has to act like Roblox for an exploit to be meaningful is modelled here:
-- players and characters, remotes with Roblox's argument rules, DataStores that can
-- be slow or fail, MarketplaceService with ProcessReceipt, and the smaller services
-- most games call during boot. Things with no server-side effect (sounds, tweens'
-- in-between frames, physics) are cheap stand-ins.

local R = ...
local host, ST, task, cls, INIT = R.host, R.ST, R.task, R.cls, R.INIT
local v3, cf, CFrame = R.v3, R.cf, R.CFrame
local newInstance, isA, fireIf, signalOf = R.newInstance, R.isA, R.fireIf, R.signalOf

local function event(kind, data)
	host.event(kind, data or {})
end
R.event = event

local function yieldApi(kind)
	return R.yieldAsync(kind, { 0.05, 0.25 })
end

---------------------------------------------------------------------------- deep copy

-- Copies a value the way a DataStore or a Bindable would (no metatables, no sharing).
local function deepCopy(v, seen)
	if type(v) ~= "table" or R.TYPE[v] then
		return v
	end
	seen = seen or {}
	if seen[v] then
		error("tables cannot be cyclic", 0)
	end
	seen[v] = true
	local out = {}
	for k, x in v do
		out[deepCopy(k, seen)] = deepCopy(x, seen)
	end
	seen[v] = nil
	return out
end
R.deepCopy = deepCopy

---------------------------------------------------------------------------- PVInstance / parts

local IDENT = cf(0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1)
local function partCF(s)
	return s.props.CFrame or IDENT
end

do
	local M, G, Sx, D, E = cls("BasePart")
	G.CFrame = function(_, s) return partCF(s) end
	G.Position = function(_, s) return partCF(s).Position end
	G.Orientation = function(_, s)
		local c = partCF(s)
		local x, y, z = c:ToEulerAnglesYXZ()
		return v3(math.deg(x), math.deg(y), math.deg(z))
	end
	G.Rotation = G.Orientation
	G.Size = function(_, s) return s.props.Size or v3(4, 1, 2) end
	G.AssemblyRootPart = function(self) return self end
	G.Mass = function(_, s)
		local z = s.props.Size or v3(4, 1, 2)
		return z.X * z.Y * z.Z * 0.7
	end
	G.AssemblyMass = G.Mass
	Sx.CFrame = function(self, s, v)
		if not R.isCF(v) then
			error("Unable to assign property CFrame. CFrame expected", 3)
		end
		s.props.CFrame = v
		R.propChanged(self, "CFrame")
		R.propChanged(self, "Position")
	end
	Sx.Position = function(self, s, v)
		if not R.isV3(v) then
			error("Unable to assign property Position. Vector3 expected", 3)
		end
		s.props.CFrame = CFrame.new(v.X, v.Y, v.Z) * partCF(s).Rotation
		R.propChanged(self, "Position")
		R.propChanged(self, "CFrame")
	end
	Sx.Orientation = function(self, s, v)
		local p = partCF(s).Position
		s.props.CFrame = CFrame.new(p.X, p.Y, p.Z) * CFrame.fromOrientation(math.rad(v.X), math.rad(v.Y), math.rad(v.Z))
		R.propChanged(self, "CFrame")
	end
	D.Anchored = false
	D.CanCollide = true
	D.CanTouch = true
	D.CanQuery = true
	D.Transparency = 0
	D.Reflectance = 0
	D.Locked = false
	D.Massless = false
	D.CollisionGroup = "Default"
	D.CastShadow = true
	D.Color = function() return R.c3(0.64, 0.64, 0.64) end
	D.BrickColor = function() return R.BrickColor.new("Medium stone grey") end
	D.Material = function() return R.Enum.Material.Plastic end
	D.AssemblyLinearVelocity = function() return v3() end
	D.AssemblyAngularVelocity = function() return v3() end
	D.Velocity = function() return v3() end
	D.LocalTransparencyModifier = 0
	E.Touched, E.TouchEnded = true, true
	function M.GetMass(self) return self.Mass end
	function M.GetTouchingParts() return {} end
	function M.GetConnectedParts(self) return { self } end
	function M.GetJoints() return {} end
	function M.GetRootPart(self) return self end
	function M.SetNetworkOwner(_, _) end
	function M.SetNetworkOwnershipAuto() end
	function M.GetNetworkOwner() return nil end
	function M.CanSetNetworkOwnership() return true, nil end
	function M.ApplyImpulse() end
	function M.ApplyAngularImpulse() end
	function M.BreakJoints() end
	function M.GetPivot(self) return self.CFrame end
	function M.PivotTo(self, c) self.CFrame = c end
	function M.GetVelocityAtPosition() return v3() end
	function M.SubtractAsync() error("CSG operations are not available in Arbiter's sandbox", 2) end
	M.UnionAsync = M.SubtractAsync
	M.IntersectAsync = M.SubtractAsync
	function M.Resize() return true end
end

local function partsOf(root)
	local out = {}
	if isA(ST[root].ClassName, "BasePart") then
		out[1] = root
	end
	R.eachDescendant(root, function(d)
		if isA(ST[d].ClassName, "BasePart") then
			out[#out + 1] = d
		end
	end)
	return out
end

local function resolveRef(v)
	if type(v) == "table" and v.__ref ~= nil then
		return R.bySidPath(host.path(v.__ref))
	end
	return v
end
R.resolveRef = resolveRef

local function boundingBox(root)
	local parts = partsOf(root)
	if #parts == 0 then
		return IDENT, v3()
	end
	local minX, minY, minZ = math.huge, math.huge, math.huge
	local maxX, maxY, maxZ = -math.huge, -math.huge, -math.huge
	for _, p in parts do
		local s = ST[p]
		local c, z = partCF(s), s.props.Size or v3(4, 1, 2)
		local hx, hy, hz = z.X / 2, z.Y / 2, z.Z / 2
		-- world-space half extents of a rotated box
		local ex = math.abs(c.r00) * hx + math.abs(c.r01) * hy + math.abs(c.r02) * hz
		local ey = math.abs(c.r10) * hx + math.abs(c.r11) * hy + math.abs(c.r12) * hz
		local ez = math.abs(c.r20) * hx + math.abs(c.r21) * hy + math.abs(c.r22) * hz
		minX, maxX = math.min(minX, c.x - ex), math.max(maxX, c.x + ex)
		minY, maxY = math.min(minY, c.y - ey), math.max(maxY, c.y + ey)
		minZ, maxZ = math.min(minZ, c.z - ez), math.max(maxZ, c.z + ez)
	end
	return CFrame.new((minX + maxX) / 2, (minY + maxY) / 2, (minZ + maxZ) / 2), v3(maxX - minX, maxY - minY, maxZ - minZ)
end

do
	local M, G, Sx = cls("Model")
	G.PrimaryPart = function(self, s)
		local v = resolveRef(s.props.PrimaryPart)
		if v ~= s.props.PrimaryPart then
			s.props.PrimaryPart = v
		end
		return v
	end
	Sx.PrimaryPart = function(self, s, v) s.props.PrimaryPart = v; R.propChanged(self, "PrimaryPart") end
	G.WorldPivot = function(self, s)
		return s.props.WorldPivot or M.GetPivot(self)
	end
	function M.GetPivot(self)
		local s = ST[self]
		local pp = G.PrimaryPart(self, s)
		if pp then
			return pp.CFrame * (s.props.PivotOffset or IDENT)
		end
		if s.props.WorldPivot then
			return s.props.WorldPivot
		end
		return (boundingBox(self))
	end
	function M.PivotTo(self, target)
		if not R.isCF(target) then
			error("PivotTo expects a CFrame", 2)
		end
		local delta = target * M.GetPivot(self):Inverse()
		for _, p in partsOf(self) do
			local ps = ST[p]
			ps.props.CFrame = delta * partCF(ps)
		end
		local s = ST[self]
		if s.props.WorldPivot then
			s.props.WorldPivot = target
		end
	end
	function M.SetPrimaryPartCFrame(self, c)
		local pp = self.PrimaryPart
		if not pp then
			error("Model:SetPrimaryPartCFrame() failed because no PrimaryPart has been set", 2)
		end
		M.PivotTo(self, c)
	end
	function M.GetPrimaryPartCFrame(self)
		local pp = self.PrimaryPart
		return if pp then pp.CFrame else IDENT
	end
	function M.GetBoundingBox(self) return boundingBox(self) end
	function M.GetExtentsSize(self)
		local _, z = boundingBox(self)
		return z
	end
	function M.MoveTo(self, pos) M.PivotTo(self, CFrame.new(pos.X, pos.Y, pos.Z)) end
	function M.TranslateBy(self, d) M.PivotTo(self, M.GetPivot(self) + d) end
	function M.GetScale(self) return ST[self].scale or 1 end
	function M.ScaleTo(self, k)
		if type(k) ~= "number" or k ~= k or k <= 0 then
			error("Model:ScaleTo() scale factor must be a positive number", 2)
		end
		local s = ST[self]
		local f = k / (s.scale or 1)
		s.scale = k
		local pivot = M.GetPivot(self)
		for _, p in partsOf(self) do
			local ps = ST[p]
			local rel = pivot:ToObjectSpace(partCF(ps))
			local pos = rel.Position * f
			ps.props.CFrame = pivot * (CFrame.new(pos.X, pos.Y, pos.Z) * rel.Rotation)
			ps.props.Size = (ps.props.Size or v3(4, 1, 2)) * f
		end
	end
	function M.BreakJoints() end
	function M.MakeJoints() end
	function M.GetModelCFrame(self) return M.GetPivot(self) end
	function M.GetModelSize(self) return M.GetExtentsSize(self) end
end

---------------------------------------------------------------------------- value objects

do
	local INT_MIN = -9223372036854775808
	local function valueClass(name, default, coerce)
		local _, G, Sx, D = cls(name)
		D.Value = default
		Sx.Value = function(self, s, v)
			if coerce then
				v = coerce(v)
			end
			local old = s.props.Value
			s.props.Value = v
			if old ~= v or v ~= v then
				R.propChanged(self, "Value")
			end
		end
		return G
	end
	valueClass("IntValue", 0, function(v)
		v = tonumber(v)
		if v == nil then
			error("Unable to assign property Value. int64 expected", 4)
		end
		if v ~= v or v == math.huge or v == -math.huge then
			return INT_MIN -- what Roblox stores for a non-finite int64
		end
		return if v >= 0 then math.floor(v) else -math.floor(-v)
	end)
	valueClass("NumberValue", 0, function(v)
		v = tonumber(v)
		if v == nil then
			error("Unable to assign property Value. double expected", 4)
		end
		return v
	end)
	valueClass("StringValue", "", function(v) return tostring(v) end)
	valueClass("BoolValue", false, function(v) return not not v end)
	local og = valueClass("ObjectValue", nil)
	og.Value = function(_, s)
		local v = resolveRef(s.props.Value)
		s.props.Value = v
		return v
	end
	valueClass("CFrameValue", IDENT)
	valueClass("Vector3Value", v3())
	valueClass("Color3Value", R.c3(0, 0, 0))
	valueClass("BrickColorValue", nil)
	valueClass("RayValue", nil)
	for _, n in { "IntValue", "NumberValue", "StringValue", "BoolValue", "ObjectValue", "CFrameValue", "Vector3Value", "Color3Value", "BrickColorValue", "RayValue" } do
		local M, _, _, _, E = cls(n)
		E.Changed = true
	end
end

---------------------------------------------------------------------------- replication

-- Containers whose contents exist on clients. An Instance anywhere else arrives on
-- the server as nil when a client sends it (and is nil on the client when sent down).
local REPLICATED = {
	Workspace = true, ReplicatedStorage = true, ReplicatedFirst = true, Players = true, Lighting = true,
	StarterGui = true, StarterPack = true, StarterPlayer = true, Teams = true, SoundService = true,
	Chat = true, TextChatService = true, MaterialService = true,
}
local function isReplicated(inst)
	local p = inst
	while p do
		local s = ST[p]
		if s.Parent == R.game then
			return REPLICATED[s.ClassName] == true
		end
		if s.Parent == nil then
			return false
		end
		p = s.Parent
	end
	return false
end
R.isReplicated = isReplicated

local function isArray(t)
	local n = 0
	for k in t do
		if type(k) ~= "number" or k < 1 or k % 1 ~= 0 then
			return false
		end
		n += 1
	end
	return n == #t
end

-- Applies Roblox's rules for values crossing the network (appendix A): functions
-- become nil, metatables are stripped, Instances the other side can't see become
-- nil, NaN and infinities survive, dictionary keys become strings, mixed tables lose
-- their array part... and cycles are an error on the sender.
local function replicate(v, seen, depth)
	local tv = type(v)
	if tv == "function" or tv == "thread" then
		return nil
	end
	if tv == "userdata" then
		if R.isInstance(v) then
			if ST[v].destroyed or not isReplicated(v) then
				return nil
			end
			return v
		end
		return nil
	end
	if tv ~= "table" then
		return v
	end
	if R.TYPE[v] then
		return v -- Vector3, CFrame, EnumItem...: value types copy as-is
	end
	seen = seen or {}
	depth = (depth or 0) + 1
	if seen[v] then
		error("tables cannot be cyclic", 0)
	end
	if depth > 100 then
		error("Tables nested too deeply", 0)
	end
	seen[v] = true
	local out = {}
	if isArray(v) then
		for i = 1, #v do
			out[i] = replicate(v[i], seen, depth)
		end
	else
		local hasArray = false
		local hasHash = false
		for k in v do
			if type(k) == "number" and k >= 1 and k % 1 == 0 then
				hasArray = true
			else
				hasHash = true
			end
		end
		for k, x in v do
			local mixedDrop = hasArray and hasHash and type(k) == "number"
			if not mixedDrop then
				local key = k
				if type(k) ~= "string" then
					if R.isInstance(k) then
						key = nil -- Instance keys don't survive
					else
						key = tostring(k)
					end
				end
				if key ~= nil then
					out[key] = replicate(x, seen, depth)
				end
			end
		end
	end
	seen[v] = nil
	return out
end
R.replicate = replicate

---------------------------------------------------------------------------- remotes

R.remoteList = {} -- every RemoteEvent / RemoteFunction proxy, in creation order
R.inbox = {} -- userId -> list of { remote, args } sent by FireClient

local function trackRemote(p)
	R.remoteList[#R.remoteList + 1] = p
end

local function playersArg(p, what)
	if not R.isInstance(p) or ST[p].ClassName ~= "Player" then
		error(("%s: player argument must be a Player object"):format(what), 3)
	end
end

local function fullName(i)
	return R.METHODS.Instance.GetFullName(i)
end

local function sendToClient(remote, player, ...)
	local s = ST[player]
	if s.left then
		return
	end
	local args = table.pack(...)
	local out = { n = args.n }
	for i = 1, args.n do
		out[i] = replicate(args[i])
	end
	local box = R.inbox[s.props.UserId]
	if box then
		box[#box + 1] = { remote = fullName(remote), args = out, t = R.S.now }
		if #box > 400 then
			table.remove(box, 1)
		end
	end
end

for _, name in { "RemoteEvent", "UnreliableRemoteEvent" } do
	local M, _, _, _, E = cls(name)
	E.OnServerEvent, E.OnClientEvent = true, true
	INIT[name] = function(p) trackRemote(p) end
	function M.FireClient(self, player, ...)
		playersArg(player, "FireClient")
		sendToClient(self, player, ...)
	end
	function M.FireAllClients(self, ...)
		for _, pl in R.playerList do
			sendToClient(self, pl, ...)
		end
	end
	function M.FireServer()
		error("FireServer can only be called from the client", 2)
	end
end

do
	local M, G, Sx, _, E = cls("RemoteFunction")
	INIT.RemoteFunction = function(p) trackRemote(p) end
	G.OnServerInvoke = function()
		error("OnServerInvoke is a callback member of RemoteFunction; you can only set the callback value, get is not available", 3)
	end
	Sx.OnServerInvoke = function(self, s, fn)
		s.callbacks = s.callbacks or {}
		s.callbacks.OnServerInvoke = fn
	end
	Sx.OnClientInvoke = function() end
	function M.InvokeClient(self, player, ...)
		playersArg(player, "InvokeClient")
		sendToClient(self, player, ...)
		R.yieldAsync("invoke_client", { 0.1, 0.5 })
		return nil -- an exploiter's client can answer anything; Arbiter's answers nothing
	end
	function M.InvokeServer()
		error("InvokeServer can only be called from the client", 2)
	end
end

do
	local M, _, _, _, E = cls("BindableEvent")
	E.Event = true
	function M.Fire(self, ...)
		local args = table.pack(...)
		for i = 1, args.n do
			if type(args[i]) == "table" and not R.TYPE[args[i]] then
				args[i] = deepCopy(args[i])
			elseif type(args[i]) == "function" then
				args[i] = nil
			end
		end
		fireIf(self, "Event", table.unpack(args, 1, args.n))
	end
	local FM, FG, FS = cls("BindableFunction")
	FS.OnInvoke = function(self, s, fn)
		s.callbacks = s.callbacks or {}
		s.callbacks.OnInvoke = fn
	end
	FG.OnInvoke = function() error("OnInvoke is a callback member of BindableFunction", 3) end
	function FM.Invoke(self, ...)
		local s = ST[self]
		local fn = s.callbacks and s.callbacks.OnInvoke
		while not fn do
			R.sleep(R.S.frame)
			fn = s.callbacks and s.callbacks.OnInvoke
		end
		return fn(...)
	end
end

---------------------------------------------------------------------------- prompts, detectors

do
	local _, _, _, D, E = cls("ProximityPrompt")
	E.Triggered, E.TriggerEnded, E.PromptButtonHoldBegan, E.PromptButtonHoldEnded, E.PromptShown, E.PromptHidden = true, true, true, true, true, true
	D.Enabled = true
	D.MaxActivationDistance = 10
	D.HoldDuration = 0
	D.RequiresLineOfSight = true
	D.ActionText = "Interact"
	D.ObjectText = ""
	local _, _, _, CD, CE = cls("ClickDetector")
	CE.MouseClick, CE.RightMouseClick, CE.MouseHoverEnter, CE.MouseHoverLeave = true, true, true, true
	CD.MaxActivationDistance = 32
	local _, _, _, _, TE = cls("Tool")
	TE.Activated, TE.Deactivated, TE.Equipped, TE.Unequipped = true, true, true, true
	local SM, _, _, SD, SE = cls("Seat")
	SD.Occupant = nil
	local _, _, _, VD = cls("VehicleSeat")
	VD.Occupant = nil
	VD.Throttle, VD.Steer = 0, 0
	VD.MaxSpeed = 25
end

---------------------------------------------------------------------------- humanoid & character

do
	local M, G, Sx, D, E = cls("Humanoid")
	for _, e in { "Died", "HealthChanged", "MoveToFinished", "Running", "Jumping", "StateChanged", "Seated", "Touched", "AnimationPlayed", "FreeFalling", "GettingUp", "Climbing", "Swimming", "PlatformStanding", "FallingDown", "Ragdoll", "Strafing" } do
		E[e] = true
	end
	D.Health = 100
	D.MaxHealth = 100
	D.WalkSpeed = 16
	D.JumpPower = 50
	D.JumpHeight = 7.2
	D.UseJumpPower = true
	D.HipHeight = 2
	D.Sit = false
	D.Jump = false
	D.PlatformStand = false
	D.AutoRotate = true
	D.DisplayName = ""
	D.RequiresNeck = true
	D.BreakJointsOnDeath = true
	D.FloorMaterial = function() return R.Enum.Material.Plastic end
	D.MoveDirection = function() return v3() end
	D.RigType = function() return R.Enum.HumanoidRigType.R15 end
	D.SeatPart = nil
	G.RootPart = function(self, s)
		local model = s.Parent
		return model and R.findChild(model, "HumanoidRootPart")
	end
	Sx.Health = function(self, s, v)
		v = tonumber(v) or 0
		local max = s.props.MaxHealth or 100
		if v > max then
			v = max
		end
		local old = s.props.Health or 100
		s.props.Health = v
		if old ~= v then
			R.propChanged(self, "Health")
			fireIf(self, "HealthChanged", v)
		end
		if v <= 0 and old > 0 and not s.dead then
			s.dead = true
			fireIf(self, "Died")
			local model = s.Parent
			local pl = model and R.playerFromCharacter(model)
			if pl then
				task.delay(R.config.respawnTime or 5, function()
					if ST[pl].props.Character == model and not ST[pl].left then
						R.loadCharacter(pl)
					end
				end)
			end
		end
	end
	function M.TakeDamage(self, n)
		local h = self.Health
		self.Health = h - (tonumber(n) or 0)
	end
	function M.MoveTo(self, pos)
		local root = self.RootPart
		if root then
			task.delay(0.5, function()
				root.Position = pos
				fireIf(self, "MoveToFinished", true)
			end)
		end
	end
	function M.Move() end
	function M.GetState(self)
		return if ST[self].dead then R.Enum.HumanoidStateType.Dead else R.Enum.HumanoidStateType.Running
	end
	function M.ChangeState(self, st)
		if st == R.Enum.HumanoidStateType.Dead then
			self.Health = 0
		end
	end
	function M.SetStateEnabled() end
	function M.GetStateEnabled() return true end
	function M.LoadAnimation(self, anim)
		local t = newInstance("AnimationTrack", "AnimationTrack")
		ST[t].props.Animation = anim
		return t
	end
	function M.GetPlayingAnimationTracks() return {} end
	function M.EquipTool(self, tool)
		local model = ST[self].Parent
		if model and tool then
			tool.Parent = model
		end
	end
	function M.UnequipTools(self)
		local model = ST[self].Parent
		local pl = model and R.playerFromCharacter(model)
		if not pl then return end
		local bp = R.findChild(pl, "Backpack")
		for _, c in model:GetChildren() do
			if ST[c].ClassName == "Tool" then
				c.Parent = bp
			end
		end
	end
	function M.ApplyDescription() end
	function M.ApplyDescriptionReset() end
	function M.GetAppliedDescription() return newInstance("HumanoidDescription") end
	function M.BuildRigFromAttachments() end
	function M.AddAccessory(self, acc)
		acc.Parent = ST[self].Parent
	end
	function M.RemoveAccessories(self)
		local model = ST[self].Parent
		if not model then return end
		for _, c in model:GetChildren() do
			if isA(ST[c].ClassName, "Accoutrement") then
				c:Destroy()
			end
		end
	end
	function M.GetAccessories(self)
		local out = {}
		local model = ST[self].Parent
		for _, c in model and model:GetChildren() or {} do
			if isA(ST[c].ClassName, "Accoutrement") then
				out[#out + 1] = c
			end
		end
		return out
	end
	function M.GetLimb() return R.Enum.Limb.Unknown end
	local AM = cls("AnimationTrack")
	local _, _, _, AD, AE = cls("AnimationTrack")
	AE.Stopped, AE.Ended, AE.KeyframeReached, AE.DidLoop = true, true, true, true
	AD.IsPlaying = false
	AD.Length = 1
	AD.Speed = 1
	AD.TimePosition = 0
	AD.Looped = false
	function AM.Play(self) ST[self].props.IsPlaying = true end
	function AM.Stop(self) ST[self].props.IsPlaying = false; fireIf(self, "Stopped") end
	function AM.AdjustSpeed() end
	function AM.AdjustWeight() end
	function AM.GetMarkerReachedSignal(self, name) return signalOf(self, "marker:" .. tostring(name)) end
	function AM.GetTimeOfKeyframe() return 0 end
	local AnM = cls("Animator")
	AnM.LoadAnimation = M.LoadAnimation
	AnM.GetPlayingAnimationTracks = M.GetPlayingAnimationTracks
	function AnM.ApplyJointVelocities() end
end

local function newPart(name, size, pos, parent)
	local p, s = newInstance("Part", name)
	s.props.Size = size
	s.props.CFrame = CFrame.new(pos.X, pos.Y, pos.Z)
	R.setParent(p, parent)
	return p
end

function R.playerFromCharacter(model)
	for _, pl in R.playerList do
		if ST[pl].props.Character == model then
			return pl
		end
	end
	return nil
end

local SPAWN = v3(0, 5, 0)
function R.loadCharacter(pl)
	local ps = ST[pl]
	local old = ps.props.Character
	if old then
		fireIf(pl, "CharacterRemoving", old)
		old:Destroy()
	end
	local model = newInstance("Model", ps.Name)
	local spawnAt = R.spawnPosition and R.spawnPosition(pl) or SPAWN
	local hrp = newPart("HumanoidRootPart", v3(2, 2, 1), spawnAt, model)
	ST[hrp].props.Transparency = 1
	newPart("Head", v3(2, 1, 1), spawnAt + v3(0, 1.5, 0), model)
	newPart("UpperTorso", v3(2, 1.6, 1), spawnAt, model)
	local hum = newInstance("Humanoid", "Humanoid")
	ST[hum].props.DisplayName = ps.props.DisplayName
	R.setParent(hum, model)
	R.setParent(newInstance("Animator", "Animator"), hum)
	ST[model].props.PrimaryPart = hrp
	ps.props.Character = model
	R.setParent(model, R.workspace)
	R.propChanged(pl, "Character")
	fireIf(pl, "CharacterAdded", model)
	fireIf(pl, "CharacterAppearanceLoaded", model)
	return model
end

---------------------------------------------------------------------------- Players

R.playerList = {}

do
	local M, G, Sx, D, E = cls("Player")
	for _, e in { "CharacterAdded", "CharacterRemoving", "CharacterAppearanceLoaded", "Chatted", "Idled", "OnTeleport" } do
		E[e] = true
	end
	D.AccountAge = 365
	D.MembershipType = function() return R.Enum.MembershipType.None end
	D.Team = nil
	D.TeamColor = function() return R.BrickColor.new("White") end
	D.Neutral = true
	D.RespawnLocation = nil
	D.CameraMaxZoomDistance = 128
	D.CameraMinZoomDistance = 0.5
	D.CanLoadCharacterAppearance = true
	D.HasVerifiedBadge = false
	D.LocaleId = "en-us"
	D.FollowUserId = 0
	D.GameplayPaused = false
	D.ReplicationFocus = nil
	D.AutoJumpEnabled = true
	D.CharacterAppearanceId = 0
	Sx.UserId = function() error("Unable to assign property UserId. Property is read only", 3) end
	Sx.Character = function(self, s, v)
		s.props.Character = v
		R.propChanged(self, "Character")
	end
	function M.Kick(self, msg)
		local s = ST[self]
		if s.left then return end
		event("kick", { userId = s.props.UserId, message = tostring(msg or "") })
		s.kicked = true
		task.defer(function() R.removePlayer(s.props.UserId) end)
	end
	function M.LoadCharacter(self) R.loadCharacter(self) end
	M.LoadCharacterAsync = M.LoadCharacter
	function M.LoadCharacterWithHumanoidDescription(self) R.loadCharacter(self) end
	function M.GetRankInGroup(_, _) yieldApi("group"); return 0 end
	function M.GetRoleInGroup(_, _) yieldApi("group"); return "Guest" end
	function M.IsInGroup(_, _) yieldApi("group"); return false end
	function M.IsInGroupAsync(_, _) yieldApi("group"); return false end
	function M.GetRankInGroupAsync(_, _) yieldApi("group"); return 0 end
	function M.IsFriendsWith(_, _) yieldApi("friends"); return false end
	function M.IsFriendsWithAsync(_, _) yieldApi("friends"); return false end
	function M.GetFriendsOnline() yieldApi("friends"); return {} end
	function M.GetFriendsOnlineAsync() yieldApi("friends"); return {} end
	function M.GetJoinData() return { SourceGameId = 0, SourcePlaceId = 0, Members = {} } end
	function M.HasAppearanceLoaded() return true end
	function M.RequestStreamAroundAsync() R.sleep(R.S.frame) end
	function M.ClearCharacterAppearance() end
	function M.DistanceFromCharacter(self, pos)
		local c = ST[self].props.Character
		local hrp = c and R.findChild(c, "HumanoidRootPart")
		if not hrp then return 0 end
		return (hrp.Position - pos).Magnitude
	end
	function M.GetNetworkPing() return 0.08 end
	function M.GetMouse() error("GetMouse can only be called from a LocalScript", 2) end
	function M.SetSuperSafeChat() end
	function M.GetUnder13() return false end
	function M.SetAccountAge() end
	function M.AddReplicationFocus() end
	function M.RemoveReplicationFocus() end
	function M.GetUnderage() return false end
end

do
	local M, G, Sx, D, E = cls("Players")
	E.PlayerAdded, E.PlayerRemoving, E.PlayerMembershipChanged, E.UserSubscriptionStatusChanged = true, true, true, true
	D.MaxPlayers = 30
	D.PreferredPlayers = 30
	D.CharacterAutoLoads = true
	D.RespawnTime = 5
	D.BubbleChat = true
	D.ClassicChat = false
	D.LocalPlayer = nil
	G.NumPlayers = function() return #R.playerList end
	function M.GetPlayers() return table.clone(R.playerList) end
	M.getPlayers = M.GetPlayers
	M.players = M.GetPlayers
	function M.GetPlayerByUserId(_, id)
		for _, p in R.playerList do
			if ST[p].props.UserId == id then return p end
		end
		return nil
	end
	M.getPlayerByUserId = M.GetPlayerByUserId
	function M.GetPlayerFromCharacter(_, model)
		if model == nil then return nil end
		return R.playerFromCharacter(model)
	end
	M.playerFromCharacter = M.GetPlayerFromCharacter
	function M.GetUserIdFromNameAsync(_, name)
		yieldApi("players_web")
		for _, p in R.playerList do
			if ST[p].Name == name then return ST[p].props.UserId end
		end
		error("Players:GetUserIdFromNameAsync() failed: Unknown user", 2)
	end
	function M.GetNameFromUserIdAsync(_, id)
		yieldApi("players_web")
		for _, p in R.playerList do
			if ST[p].props.UserId == id then return ST[p].Name end
		end
		return "User" .. tostring(id)
	end
	function M.GetUserThumbnailAsync() return "rbxthumb://type=AvatarHeadShot&id=1&w=150&h=150", true end
	function M.GetHumanoidDescriptionFromUserId() yieldApi("players_web"); return newInstance("HumanoidDescription") end
	M.GetHumanoidDescriptionFromUserIdAsync = M.GetHumanoidDescriptionFromUserId
	function M.GetHumanoidDescriptionFromOutfitId() yieldApi("players_web"); return newInstance("HumanoidDescription") end
	function M.GetCharacterAppearanceInfoAsync() yieldApi("players_web"); return { assets = {}, bodyColors = {} } end
	function M.GetFriendsAsync() yieldApi("friends"); return R.emptyPages() end
	function M.BanAsync(_, cfg)
		event("ban", { config = R.export(cfg) })
		for _, id in (type(cfg) == "table" and cfg.UserIds) or {} do
			local p = M.GetPlayerByUserId(nil, id)
			if p then p:Kick("Banned") end
		end
	end
	function M.UnbanAsync() end
	function M.GetBanHistoryAsync() return R.emptyPages() end
	function M.CreateHumanoidModelFromDescription()
		local m = newInstance("Model", "Character")
		R.setParent(newInstance("Humanoid", "Humanoid"), m)
		return m
	end
	function M.Chat() end
	function M.SetChatStyle() end
end

function R.addPlayer(userId, name)
	local pl, s = newInstance("Player", name)
	s.props.UserId = userId
	s.props.DisplayName = name
	s.props.Character = nil
	R.inbox[userId] = {}
	R.setParent(newInstance("Backpack", "Backpack"), pl)
	local gui = newInstance("PlayerGui", "PlayerGui")
	R.setParent(gui, pl)
	-- StarterGui contents are copied into PlayerGui on spawn (ResetOnSpawn aside)
	local sg = R.game:FindFirstChildOfClass("StarterGui")
	if sg then
		for _, c in sg:GetChildren() do
			local cc = c:Clone()
			if cc then
				R.setParent(cc, gui)
			end
		end
	end
	R.playerList[#R.playerList + 1] = pl
	R.setParent(pl, R.players)
	fireIf(R.players, "PlayerAdded", pl)
	if R.players.CharacterAutoLoads then
		task.delay(R.S.frame, function()
			if not s.left and s.props.Character == nil then
				R.loadCharacter(pl)
			end
		end)
	end
	return pl
end

function R.removePlayer(userId)
	for i, pl in R.playerList do
		local s = ST[pl]
		if s.props.UserId == userId and not s.left then
			fireIf(R.players, "PlayerRemoving", pl)
			s.left = true
			table.remove(R.playerList, i)
			local c = s.props.Character
			if c then
				fireIf(pl, "CharacterRemoving", c)
				c:Destroy()
			end
			R.setParent(pl, nil)
			return true
		end
	end
	return false
end

---------------------------------------------------------------------------- DataModel

R.closeHandlers = {}

do
	local M, G, Sx, D, E = cls("DataModel")
	E.Close, E.Loaded, E.ItemChanged, E.GraphicsQualityChangeRequest = true, true, true, true
	G.PlaceId = function() return R.config.placeId or 0 end
	G.GameId = function() return R.config.gameId or 0 end
	G.JobId = function() return R.config.jobId or "00000000-0000-4000-8000-000000000001" end
	G.PlaceVersion = function() return 1 end
	G.CreatorId = function() return R.config.creatorId or 0 end
	G.CreatorType = function() return R.Enum.CreatorType.User end
	G.PrivateServerId = function() return "" end
	G.PrivateServerOwnerId = function() return 0 end
	G.Workspace = function() return R.workspace end
	G.VIPServerId = G.PrivateServerId
	G.VIPServerOwnerId = G.PrivateServerOwnerId
	G.Genre = function() return R.Enum.Genre.All end
	function M.GetService(self, name)
		local svc = R.getService(name)
		if svc == nil then
			error(("'%s' is not a valid Service name"):format(tostring(name)), 2)
		end
		return svc
	end
	M.getService = M.GetService
	M.service = M.GetService
	function M.FindService(_, name) return R.getService(name, true) end
	function M.BindToClose(_, fn)
		if type(fn) ~= "function" then error("BindToClose expects a function", 2) end
		R.closeHandlers[#R.closeHandlers + 1] = fn
	end
	function M.IsLoaded() return true end
	function M.GetJobsInfo() return {} end
	function M.Shutdown() event("shutdown") end
	function M.GetMessage() return "" end
	function M.GetRemoteBuildMode() return false end
	function M.SetPlaceId() end
	function M.SetUniverseId() end
	function M.GetObjects() error("GetObjects is not available in Arbiter's sandbox", 2) end
	function M.HttpGet() error("HttpGet is not available in Arbiter's sandbox", 2) end
end

local SERVICE_ALIAS = { workspace = "Workspace", Workspace = "Workspace" }

function R.getService(name, findOnly)
	if type(name) ~= "string" then
		return nil
	end
	name = SERVICE_ALIAS[name] or name
	local cached = R.serviceCache[name]
	if cached then
		return cached
	end
	for _, c in R.kidsOf(R.game) do
		if ST[c].ClassName == name then
			R.serviceCache[name] = c
			return c
		end
	end
	if findOnly or not R.SERVICE_CLASSES[name] then
		return nil
	end
	local svc = newInstance(name, name)
	R.setParent(svc, R.game)
	R.serviceCache[name] = svc
	return svc
end
R.serviceCache = {}

---------------------------------------------------------------------------- RunService

do
	local M, G, _, D, E = cls("RunService")
	for _, e in { "Heartbeat", "Stepped", "PostSimulation", "PreSimulation", "PreAnimation", "PreRender", "RenderStepped" } do
		E[e] = true
	end
	INIT.RunService = function(p, s)
		s.sigs = {}
		local hb = R.newSignal("Heartbeat")
		local st = R.newSignal("Stepped")
		s.sigs.Heartbeat = hb
		s.sigs.PostSimulation = hb
		s.sigs.Stepped = st
		s.sigs.PreSimulation = st
		R.S.heartbeat = hb
		R.S.stepped = st
	end
	D.ClientGitHash = ""
	function M.IsServer() return true end
	function M.IsClient() return false end
	function M.IsStudio() return R.config.studio == true end
	function M.IsRunning() return true end
	function M.IsRunMode() return false end
	function M.IsEdit() return false end
	function M.BindToRenderStep() error("BindToRenderStep can only be called from the client", 2) end
	function M.UnbindFromRenderStep() end
	function M.Run() end
	function M.Pause() end
	function M.Stop() end
	function M.GetCoreScriptVersion() return "0" end
	function M.GetRobloxVersion() return "0.650.0" end
end

---------------------------------------------------------------------------- Workspace

do
	local M, G, _, D, E = cls("Workspace")
	D.Gravity = 196.2
	D.FilteringEnabled = true
	D.StreamingEnabled = false
	D.FallenPartsDestroyHeight = -500
	D.CurrentCamera = nil
	D.DistributedGameTime = 0
	D.AllowThirdPartySales = false
	G.Terrain = function(self, s)
		local t = R.findChild(self, "Terrain")
		if not t then
			t = newInstance("Terrain", "Terrain")
			R.setParent(t, self)
		end
		return t
	end
	local warned = false
	function M.Raycast(_, origin, dir, params)
		if not warned then
			warned = true
			host.unmodelled("Workspace", "Raycast")
		end
		return nil
	end
	function M.Spherecast() return nil end
	function M.Blockcast() return nil end
	function M.Shapecast() return nil end
	function M.GetPartBoundsInBox() return {} end
	function M.GetPartBoundsInRadius() return {} end
	function M.GetPartsInPart() return {} end
	function M.FindPartOnRay() return nil, v3(), v3(), R.Enum.Material.Air end
	M.FindPartOnRayWithIgnoreList = M.FindPartOnRay
	M.FindPartOnRayWithWhitelist = M.FindPartOnRay
	function M.FindPartsInRegion3() return {} end
	M.FindPartsInRegion3WithIgnoreList = M.FindPartsInRegion3
	M.FindPartsInRegion3WithWhiteList = M.FindPartsInRegion3
	function M.ArePartsTouchingOthers() return false end
	function M.GetServerTimeNow() return R.EPOCH + R.S.now end
	function M.GetRealPhysicsFPS() return 60 end
	function M.GetNumAwakeParts() return 0 end
	function M.BulkMoveTo(_, parts, cfs)
		for i, p in parts do
			p.CFrame = cfs[i]
		end
	end
	function M.JoinToOutsiders() end
	function M.UnjoinFromOutsiders() end
	function M.PGSIsEnabled() return true end
	function M.SetInsertPoint() end
	local TM = cls("Terrain")
	function TM.FillBlock() end
	function TM.FillBall() end
	function TM.FillRegion() end
	function TM.FillCylinder() end
	function TM.FillWedge() end
	function TM.Clear() end
	function TM.ReadVoxels() return {}, {} end
	function TM.WriteVoxels() end
	function TM.WorldToCell(_, p) return p end
	function TM.CellCenterToWorld(_, x, y, z) return v3(x, y, z) end
	function TM.GetMaterialColor() return R.c3(0.5, 0.5, 0.5) end
	function TM.SetMaterialColor() end
	function TM.ReplaceMaterial() end
end

---------------------------------------------------------------------------- pages

local PagesM = cls("Pages")
function R.makePages(pages)
	local p, s = newInstance("Pages", "Pages")
	s.pages = pages
	s.index = 1
	s.props.IsFinished = #pages <= 1
	return p
end
function R.emptyPages()
	return R.makePages({ {} })
end
function PagesM.GetCurrentPage(self)
	local s = ST[self]
	return table.clone(s.pages[s.index] or {})
end
function PagesM.AdvanceToNextPageAsync(self)
	local s = ST[self]
	yieldApi("pages")
	if s.index >= #s.pages then
		error("No more pages", 2)
	end
	s.index += 1
	s.props.IsFinished = s.index >= #s.pages
end
for _, n in { "DataStorePages", "DataStoreKeyPages", "DataStoreVersionPages", "DataStoreListingPages", "FriendPages", "StandardPages", "CatalogPages", "InventoryPages", "OutfitPages", "BanHistoryPages", "MemoryStoreHashMapPages" } do
	R.addSuper(n, "Pages")
end

---------------------------------------------------------------------------- DataStoreService

-- Persistent state lives in R.ds: storeKey -> key -> { value, version, created,
-- updated, userIds, metadata }. Writes go through Roblox's validation, and every
-- rejected write is reported, because a save that silently fails is how data is lost.

R.ds = {}
R.dsVersion = 0

local function validUtf8(str)
	return utf8.len(str) ~= nil
end

local function validateStorable(v, path, seen)
	local tv = type(v)
	if tv == "nil" or tv == "boolean" then
		return nil
	end
	if tv == "number" then
		return nil
	end
	if tv == "string" then
		if not validUtf8(v) then
			return ("104: Cannot store invalid UTF-8 string in data store (at %s)"):format(path)
		end
		return nil
	end
	if tv == "table" then
		if R.TYPE[v] then
			return ("104: Cannot store %s in data store (at %s). Data stores can only accept valid UTF-8 characters."):format(R.typeof(v), path)
		end
		seen = seen or {}
		if seen[v] then
			return ("104: Cannot store cyclic table in data store (at %s)"):format(path)
		end
		seen[v] = true
		local arr, hash = false, false
		for k, x in v do
			if type(k) == "number" then
				arr = true
			elseif type(k) == "string" then
				hash = true
				if not validUtf8(k) then
					return ("104: Cannot store invalid UTF-8 key in data store (at %s)"):format(path)
				end
			else
				return ("104: Cannot store table with %s keys in data store (at %s)"):format(type(k), path)
			end
			local e = validateStorable(x, path .. "." .. tostring(k), seen)
			if e then
				return e
			end
		end
		if arr and hash then
			return ("104: Cannot store mixed array/dictionary table in data store (at %s)"):format(path)
		end
		if arr and not isArray(v) then
			return ("104: Cannot store array with holes in data store (at %s)"):format(path)
		end
		seen[v] = nil
		return nil
	end
	return ("104: Cannot store %s in data store (at %s)"):format(R.typeof(v), path)
end

local function storeSize(v)
	local ok, enc = pcall(R.jsonEncode, v)
	return if ok then #enc else 0
end

local KeyInfoM, KeyInfoG = cls("DataStoreKeyInfo")
local function keyInfo(rec)
	local p, s = newInstance("DataStoreKeyInfo", "DataStoreKeyInfo")
	s.props.Version = tostring(rec.version)
	s.props.CreatedTime = math.floor((R.EPOCH + rec.created) * 1000)
	s.props.UpdatedTime = math.floor((R.EPOCH + rec.updated) * 1000)
	s.rec = rec
	return p
end
function KeyInfoM.GetUserIds(self) return table.clone(ST[self].rec.userIds or {}) end
function KeyInfoM.GetMetadata(self) return table.clone(ST[self].rec.metadata or {}) end

local function dsFail(op, storeName, key)
	-- When failure injection is on, the host decides (replayably) whether this call fails.
	if R.config.datastoreFailures then
		if host.choose("datastore_fail", 2) == 2 then
			event("datastore_failure_injected", { op = op, store = storeName, key = tostring(key) })
			error(("502: API Services rejected request with error. HTTP 500 (Internal Server Error) (%s %s)"):format(op, tostring(key)), 0)
		end
	end
end

local function checkKey(key, op)
	if type(key) == "number" then
		key = tostring(key)
	end
	if type(key) ~= "string" then
		error(("101: Key name can't be empty or must be a string (%s)"):format(op), 3)
	end
	if #key == 0 then
		error("101: Key name can't be empty", 3)
	end
	if #key > 50 then
		error("102: Key name exceeds the 50 character limit", 3)
	end
	return key
end

local function writeRecord(storeKey, storeName, key, value, userIds, metadata, op)
	local err = validateStorable(value, "value")
	if not err then
		local size = storeSize(value)
		if size > 4194304 then
			err = "105: Serialized value exceeds 4MB limit"
		end
	end
	if err then
		event("datastore_rejected", { op = op, store = storeName, key = key, reason = err })
		error(err, 0)
	end
	local nonFinite = R.findNonFinite(value, "value")
	if nonFinite then
		event("datastore_nonfinite", { op = op, store = storeName, key = key, path = nonFinite })
	end
	local bucket = R.ds[storeKey]
	if not bucket then
		bucket = {}
		R.ds[storeKey] = bucket
	end
	local rec = bucket[key]
	R.dsVersion += 1
	if not rec then
		rec = { created = R.S.now }
		bucket[key] = rec
	end
	rec.value = deepCopy(value)
	rec.version = R.dsVersion
	rec.updated = R.S.now
	rec.userIds = userIds and table.clone(userIds) or rec.userIds or {}
	rec.metadata = metadata and table.clone(metadata) or rec.metadata or {}
	rec.removed = value == nil
	event("datastore_write", { op = op, store = storeName, key = key })
	return rec
end

function R.findNonFinite(v, path, seen)
	if type(v) == "number" then
		if v ~= v or v == math.huge or v == -math.huge then
			return path
		end
		return nil
	end
	if type(v) == "table" and not R.TYPE[v] then
		seen = seen or {}
		if seen[v] then return nil end
		seen[v] = true
		for k, x in v do
			local r = R.findNonFinite(x, path .. "." .. tostring(k), seen)
			if r then return r end
		end
	end
	return nil
end

do
	local M = cls("GlobalDataStore")
	local SUPERX = { DataStore = "GlobalDataStore", OrderedDataStore = "GlobalDataStore" }
	for k, v in SUPERX do
		R.addSuper(k, v)
	end

	local function sk(self)
		return ST[self].storeKey
	end

	function M.GetAsync(self, key, options)
		local s = ST[self]
		key = checkKey(key, "GetAsync")
		yieldApi("datastore")
		dsFail("GetAsync", s.storeName, key)
		local rec = R.ds[s.storeKey] and R.ds[s.storeKey][key]
		if not rec or rec.removed then
			return nil, nil
		end
		return deepCopy(rec.value), keyInfo(rec)
	end
	function M.SetAsync(self, key, value, userIds, options)
		local s = ST[self]
		key = checkKey(key, "SetAsync")
		yieldApi("datastore")
		dsFail("SetAsync", s.storeName, key)
		local md = options and ST[options] and ST[options].metadata or nil
		local rec = writeRecord(s.storeKey, s.storeName, key, value, userIds, md, "SetAsync")
		return tostring(rec.version)
	end
	function M.UpdateAsync(self, key, transform)
		local s = ST[self]
		key = checkKey(key, "UpdateAsync")
		if type(transform) ~= "function" then
			error("UpdateAsync: transform function expected", 2)
		end
		yieldApi("datastore")
		dsFail("UpdateAsync", s.storeName, key)
		local rec = R.ds[s.storeKey] and R.ds[s.storeKey][key]
		local cur = if rec and not rec.removed then deepCopy(rec.value) else nil
		local info = if rec and not rec.removed then keyInfo(rec) else nil
		local newValue, userIds, metadata = transform(cur, info)
		if newValue == nil then
			return nil, nil -- the transform cancelled the write
		end
		local w = writeRecord(s.storeKey, s.storeName, key, newValue, userIds, metadata, "UpdateAsync")
		return deepCopy(w.value), keyInfo(w)
	end
	function M.IncrementAsync(self, key, delta, userIds, options)
		local s = ST[self]
		key = checkKey(key, "IncrementAsync")
		delta = tonumber(delta or 1)
		if delta == nil or delta % 1 ~= 0 then
			error("IncrementAsync: delta must be an integer", 2)
		end
		yieldApi("datastore")
		dsFail("IncrementAsync", s.storeName, key)
		local rec = R.ds[s.storeKey] and R.ds[s.storeKey][key]
		local cur = if rec and not rec.removed then rec.value else 0
		if type(cur) ~= "number" then
			error("IncrementAsync: the value is not an integer", 2)
		end
		local w = writeRecord(s.storeKey, s.storeName, key, cur + delta, userIds, nil, "IncrementAsync")
		return w.value, keyInfo(w)
	end
	function M.RemoveAsync(self, key)
		local s = ST[self]
		key = checkKey(key, "RemoveAsync")
		yieldApi("datastore")
		dsFail("RemoveAsync", s.storeName, key)
		local rec = R.ds[s.storeKey] and R.ds[s.storeKey][key]
		if not rec or rec.removed then
			return nil, nil
		end
		local old = deepCopy(rec.value)
		rec.removed = true
		rec.value = nil
		event("datastore_write", { op = "RemoveAsync", store = s.storeName, key = key })
		return old, keyInfo(rec)
	end
	function M.GetVersionAsync(self, key, version)
		local v, info = M.GetAsync(self, key)
		return v, info
	end
	function M.GetVersionAtTimeAsync(self, key)
		return M.GetAsync(self, key)
	end
	function M.ListVersionsAsync() yieldApi("datastore"); return R.emptyPages() end
	function M.ListKeysAsync(self)
		yieldApi("datastore")
		local s = ST[self]
		local keys = {}
		for k, rec in R.ds[s.storeKey] or {} do
			if not rec.removed then
				local ki = newInstance("DataStoreKey", "DataStoreKey")
				ST[ki].props.KeyName = k
				keys[#keys + 1] = ki
			end
		end
		return R.makePages({ keys })
	end
	function M.RemoveVersionAsync() yieldApi("datastore") end
	function M.OnUpdate() return R.newSignal("OnUpdate"):Connect(function() end) end
	function M.GetSortedAsync(self, ascending, pageSize, minValue, maxValue)
		yieldApi("datastore")
		local s = ST[self]
		local rows = {}
		for k, rec in R.ds[s.storeKey] or {} do
			if not rec.removed and type(rec.value) == "number" then
				if (minValue == nil or rec.value >= minValue) and (maxValue == nil or rec.value <= maxValue) then
					rows[#rows + 1] = { key = k, value = rec.value }
				end
			end
		end
		table.sort(rows, function(a, b)
			if ascending then return a.value < b.value end
			return a.value > b.value
		end)
		pageSize = math.clamp(tonumber(pageSize) or 50, 1, 100)
		local pages, cur = {}, {}
		for _, r in rows do
			cur[#cur + 1] = r
			if #cur >= pageSize then
				pages[#pages + 1] = cur
				cur = {}
			end
		end
		pages[#pages + 1] = cur
		return R.makePages(pages)
	end
end

do
	local M = cls("DataStoreService")
	local D = R.DEFAULTS.DataStoreService
	D.AutomaticRetry = true
	local function getStore(class, name, scope)
		if type(name) ~= "string" then
			error("DataStoreService: name must be a string", 3)
		end
		if #name > 50 then
			error("DataStoreService: name exceeds 50 characters", 3)
		end
		scope = scope == nil and "global" or tostring(scope)
		local storeKey = class .. "\0" .. name .. "\0" .. scope
		R.dsStores = R.dsStores or {}
		local existing = R.dsStores[storeKey]
		if existing then
			return existing
		end
		local p, s = newInstance(class, name)
		s.storeKey = storeKey
		s.storeName = name
		R.dsStores[storeKey] = p
		return p
	end
	function M.GetDataStore(_, name, scope, options)
		if type(scope) ~= "string" and scope ~= nil and not R.isInstance(scope) then
			scope = tostring(scope)
		end
		if R.isInstance(scope) then
			scope = nil
		end
		return getStore("DataStore", name, scope)
	end
	function M.GetGlobalDataStore() return getStore("DataStore", "__global", "global") end
	function M.GetOrderedDataStore(_, name, scope) return getStore("OrderedDataStore", name, scope) end
	function M.GetRequestBudgetForRequestType() return 100 end
	function M.ListDataStoresAsync() yieldApi("datastore"); return R.emptyPages() end
	local OM = cls("DataStoreOptions")
	function OM.SetExperimentalFeatures() end
	local SM = cls("DataStoreSetOptions")
	function SM.SetMetadata(self, md) ST[self].metadata = md end
	function SM.GetMetadata(self) return ST[self].metadata or {} end
	cls("DataStoreGetOptions")
	cls("DataStoreIncrementOptions")
end

---------------------------------------------------------------------------- MemoryStoreService

do
	local M = cls("MemoryStoreService")
	R.ms = {}
	local function structure(class, name)
		local key = class .. "\0" .. tostring(name)
		local existing = R.ms[key]
		if existing then
			return existing
		end
		local p, s = newInstance(class, tostring(name))
		s.data = {}
		s.queue = {}
		R.ms[key] = p
		return p
	end
	function M.GetSortedMap(_, name) return structure("MemoryStoreSortedMap", name) end
	function M.GetHashMap(_, name) return structure("MemoryStoreHashMap", name) end
	function M.GetQueue(_, name) return structure("MemoryStoreQueue", name) end
	function M.GetUsageAsync() return { ItemsCount = 0, MemoryUsageBytes = 0 } end
	for _, class in { "MemoryStoreSortedMap", "MemoryStoreHashMap" } do
		local MM = cls(class)
		function MM.GetAsync(self, key)
			yieldApi("memorystore")
			local e = ST[self].data[tostring(key)]
			if e and e.expires > R.S.now then
				return deepCopy(e.value), e.sort
			end
			return nil
		end
		function MM.SetAsync(self, key, value, expiration, sortKey)
			yieldApi("memorystore")
			ST[self].data[tostring(key)] = { value = deepCopy(value), expires = R.S.now + (tonumber(expiration) or 3600), sort = sortKey }
			return true
		end
		function MM.UpdateAsync(self, key, fn, expiration)
			yieldApi("memorystore")
			local d = ST[self].data
			local e = d[tostring(key)]
			local cur = if e and e.expires > R.S.now then deepCopy(e.value) else nil
			local nv, ns = fn(cur, e and e.sort)
			if nv == nil then
				return nil
			end
			d[tostring(key)] = { value = deepCopy(nv), expires = R.S.now + (tonumber(expiration) or 3600), sort = ns }
			return nv
		end
		function MM.RemoveAsync(self, key)
			yieldApi("memorystore")
			ST[self].data[tostring(key)] = nil
		end
		function MM.GetRangeAsync(self, direction, count)
			yieldApi("memorystore")
			local out = {}
			for k, e in ST[self].data do
				if e.expires > R.S.now then
					out[#out + 1] = { key = k, value = deepCopy(e.value), sortKey = e.sort }
				end
			end
			table.sort(out, function(a, b) return a.key < b.key end)
			if direction == R.Enum.SortDirection.Descending then
				local rev = {}
				for i = #out, 1, -1 do rev[#rev + 1] = out[i] end
				out = rev
			end
			while #out > (tonumber(count) or 200) do
				table.remove(out)
			end
			return out
		end
		function MM.GetSizeAsync(self)
			local n = 0
			for _ in ST[self].data do n += 1 end
			return n
		end
		function MM.ListItemsAsync() return R.emptyPages() end
	end
	local QM = cls("MemoryStoreQueue")
	function QM.AddAsync(self, value)
		yieldApi("memorystore")
		local q = ST[self].queue
		q[#q + 1] = deepCopy(value)
	end
	function QM.ReadAsync(self, count)
		yieldApi("memorystore")
		local q = ST[self].queue
		local out = {}
		for i = 1, math.min(tonumber(count) or 1, #q) do
			out[i] = q[i]
		end
		return out, "read-" .. tostring(#out)
	end
	function QM.RemoveAsync(self, id)
		yieldApi("memorystore")
		local n = tonumber(tostring(id):match("%d+")) or 0
		local q = ST[self].queue
		for _ = 1, n do
			table.remove(q, 1)
		end
	end
	function QM.GetSizeAsync(self) return #ST[self].queue end
end

---------------------------------------------------------------------------- MessagingService

do
	local M = cls("MessagingService")
	R.topics = {}
	function M.SubscribeAsync(_, topic, cb)
		yieldApi("messaging")
		topic = tostring(topic)
		local sig = R.topics[topic]
		if not sig then
			sig = R.newSignal("topic:" .. topic)
			R.topics[topic] = sig
		end
		return sig:Connect(cb)
	end
	function M.PublishAsync(_, topic, message)
		local err = validateStorable(message, "message")
		if err then
			error(err, 2)
		end
		yieldApi("messaging")
		local sig = R.topics[tostring(topic)]
		if sig then
			local payload = { Data = deepCopy(message), Sent = R.EPOCH + R.S.now }
			task.delay(0.1, function()
				sig:_fire(payload)
			end)
		end
	end
end

---------------------------------------------------------------------------- MarketplaceService

R.ownedPasses = {} -- userId -> passId -> true
R.receipts = {} -- every ProcessReceipt call and its decision

do
	local M, G, Sx, D, E = cls("MarketplaceService")
	for _, e in { "PromptGamePassPurchaseFinished", "PromptProductPurchaseFinished", "PromptPurchaseFinished", "PromptBundlePurchaseFinished", "PromptPremiumPurchaseFinished", "PromptSubscriptionPurchaseFinished", "ThirdPartyPurchaseFinished", "PromptPurchaseRequested", "PromptGamePassPurchaseRequested", "PromptProductPurchaseRequested", "UserSubscriptionStatusChanged" } do
		E[e] = true
	end
	G.ProcessReceipt = function()
		error("ProcessReceipt is a callback member of MarketplaceService; you can only set the callback value, get is not available", 3)
	end
	Sx.ProcessReceipt = function(self, s, fn)
		s.callbacks = s.callbacks or {}
		s.callbacks.ProcessReceipt = fn
		R.processReceipt = fn
	end
	local function prompt(kind)
		return function(_, player, id, ...)
			local uid = if R.isInstance(player) and ST[player].ClassName == "Player" then ST[player].props.UserId else player
			event("prompt", { kind = kind, userId = uid, id = id })
		end
	end
	M.PromptGamePassPurchase = prompt("GamePass")
	M.PromptProductPurchase = prompt("Product")
	M.PromptPurchase = prompt("Asset")
	M.PromptBundlePurchase = prompt("Bundle")
	M.PromptPremiumPurchase = prompt("Premium")
	M.PromptSubscriptionPurchase = prompt("Subscription")
	M.PromptGiftPurchase = prompt("Gift")
	function M.UserOwnsGamePassAsync(_, userId, passId)
		yieldApi("marketplace")
		local owned = R.ownedPasses[userId]
		return owned ~= nil and owned[passId] == true
	end
	function M.PlayerOwnsAsset(_, _, _) yieldApi("marketplace"); return false end
	M.PlayerOwnsAssetAsync = M.PlayerOwnsAsset
	function M.PlayerOwnsBundle() yieldApi("marketplace"); return false end
	function M.UserOwnsGamePass(_, userId, passId) return M.UserOwnsGamePassAsync(nil, userId, passId) end
	function M.GetProductInfo(_, id, infoType)
		yieldApi("marketplace")
		return {
			Name = "Product " .. tostring(id),
			Description = "",
			PriceInRobux = 100,
			ProductId = id,
			AssetId = id,
			IconImageAssetId = 0,
			IsForSale = true,
			IsPublicDomain = false,
			IsLimited = false,
			IsLimitedUnique = false,
			Remaining = 0,
			Sales = 0,
			Creator = { Id = 1, Name = "Creator", CreatorType = "User" },
			AssetTypeId = 0,
			ProductType = "Developer Product",
		}
	end
	M.GetProductInfoAsync = M.GetProductInfo
	function M.GetDeveloperProductsAsync() yieldApi("marketplace"); return R.emptyPages() end
	function M.GetSubscriptionProductInfoAsync() yieldApi("marketplace"); return { Name = "Subscription", IsForSale = false } end
	function M.GetUserSubscriptionStatusAsync() yieldApi("marketplace"); return { IsSubscribed = false, IsRenewing = false } end
	function M.GetUserSubscriptionPaymentHistoryAsync() return {} end
	function M.GetUsersPriceLevelsAsync() return {} end
	function M.GetRobuxBalance() return 0 end
	function M.PerformPurchase() error("PerformPurchase is a Roblox-internal method", 2) end
	function M.RankProductsAsync() return {} end
	function M.RecommendTopProductsAsync() return {} end
	function M.SignalPromptGamePassPurchaseFinished() error("lacking capability RobloxScript", 2) end
	function M.SignalPromptProductPurchaseFinished() error("lacking capability RobloxScript", 2) end
end

---------------------------------------------------------------------------- HttpService

do
	local M, _, _, D = cls("HttpService")
	D.HttpEnabled = false
	local guidRng = R.newPrng(R.seedStream.next())
	function M.GenerateGUID(_, wrap)
		local hex = "0123456789ABCDEF"
		local parts = {}
		for i = 1, 32 do
			local n = guidRng.next() % 16
			parts[i] = hex:sub(n + 1, n + 1)
		end
		local g = table.concat(parts)
		g = ("%s-%s-4%s-%s-%s"):format(g:sub(1, 8), g:sub(9, 12), g:sub(14, 16), g:sub(17, 20), g:sub(21, 32))
		if wrap == false then
			return g
		end
		return "{" .. g .. "}"
	end
	function M.JSONEncode(_, v) return R.jsonEncode(v) end
	function M.JSONDecode(_, s) return R.jsonDecode(s) end
	function M.UrlEncode(_, s)
		return (tostring(s):gsub("[^%w%-_%.~]", function(c) return ("%%%02X"):format(string.byte(c)) end))
	end
	local function blocked(name)
		return function(_, url)
			event("http_blocked", { method = name, url = tostring(url) })
			R.sleep(R.S.frame)
			error("HttpError: ConnectFail (network access is disabled in Arbiter's sandbox)", 2)
		end
	end
	M.GetAsync = blocked("GetAsync")
	M.PostAsync = blocked("PostAsync")
	M.RequestAsync = blocked("RequestAsync")
	M.GetSecret = function() error("Can't find secret with given key", 2) end
	M.CreateWebStreamClient = blocked("CreateWebStreamClient")
end

---------------------------------------------------------------------------- tweens, collection, debris & co

do
	local M = cls("TweenService")
	local TwM, TwG, _, TwD, TwE = cls("Tween")
	TwE.Completed = true
	TwD.PlaybackState = function() return R.Enum.PlaybackState.Begin end
	function M.Create(_, inst, info, goals)
		if not R.isInstance(inst) then
			error("TweenService:Create() argument 1 must be an Instance", 2)
		end
		local t, s = newInstance("Tween", "Tween")
		s.target = inst
		s.info = info
		s.goals = goals or {}
		s.props.Instance = inst
		s.props.TweenInfo = info
		return t
	end
	function TwM.Play(self)
		local s = ST[self]
		if s.playing then return end
		s.playing = true
		s.props.PlaybackState = R.Enum.PlaybackState.Playing
		local dur = (s.info and s.info.Time) or 1
		local token = {}
		s.token = token
		task.delay(dur, function()
			if s.token ~= token then return end
			for k, v in s.goals do
				pcall(function() s.target[k] = v end)
			end
			s.playing = false
			s.props.PlaybackState = R.Enum.PlaybackState.Completed
			fireIf(self, "Completed", R.Enum.PlaybackState.Completed)
		end)
	end
	function TwM.Cancel(self)
		local s = ST[self]
		s.token = nil
		s.playing = false
		s.props.PlaybackState = R.Enum.PlaybackState.Cancelled
		fireIf(self, "Completed", R.Enum.PlaybackState.Cancelled)
	end
	function TwM.Pause(self)
		local s = ST[self]
		s.token = nil
		s.playing = false
		s.props.PlaybackState = R.Enum.PlaybackState.Paused
	end
	function M.GetValue(_, alpha) return alpha end
	function M.SmoothDamp(_, cur) return cur, 0 end
end

do
	local M = cls("CollectionService")
	R.tagSignals = {}
	local function tagSig(kind, tag)
		local key = kind .. "\0" .. tostring(tag)
		local s = R.tagSignals[key]
		if not s then
			s = R.newSignal(key)
			R.tagSignals[key] = s
		end
		return s
	end
	R.dynTagged = {} -- tag -> set of proxies tagged at runtime
	R.onTag = function(inst, tag, added)
		local set = R.dynTagged[tag]
		if not set then
			set = {}
			R.dynTagged[tag] = set
		end
		set[inst] = added or nil
		tagSig(if added then "added" else "removed", tag):_fire(inst)
	end
	local function inGame(inst)
		local p = ST[inst].Parent
		while p do
			if p == R.game then return true end
			p = ST[p].Parent
		end
		return false
	end
	function M.GetTagged(_, tag)
		local out, seen = {}, {}
		for _, path in host.tagged(tostring(tag)) do
			local inst = R.bySidPath(path)
			if inst and not seen[inst] and inst:HasTag(tag) and inGame(inst) then
				seen[inst] = true
				out[#out + 1] = inst
			end
		end
		for inst in R.dynTagged[tag] or {} do
			if not seen[inst] and ST[inst].tags and ST[inst].tags[tag] and inGame(inst) then
				seen[inst] = true
				out[#out + 1] = inst
			end
		end
		return out
	end
	function M.GetInstanceAddedSignal(_, tag) return tagSig("added", tag) end
	function M.GetInstanceRemovedSignal(_, tag) return tagSig("removed", tag) end
	function M.AddTag(_, inst, tag) inst:AddTag(tag) end
	function M.RemoveTag(_, inst, tag) inst:RemoveTag(tag) end
	function M.HasTag(_, inst, tag) return inst:HasTag(tag) end
	function M.GetTags(_, inst) return inst:GetTags() end
	function M.GetAllTags() return {} end
end

do
	local M = cls("Debris")
	function M.AddItem(_, inst, t)
		task.delay(tonumber(t) or 10, function()
			if R.isInstance(inst) then inst:Destroy() end
		end)
	end
	M.addItem = M.AddItem
	function M.SetLegacyMaxItems() end
end

do
	local M = cls("TextService")
	local FM = cls("TextFilterResult")
	function M.FilterStringAsync(_, text, userId)
		yieldApi("text_filter")
		if type(text) ~= "string" then
			error("FilterStringAsync: text must be a string", 2)
		end
		local r, s = newInstance("TextFilterResult", "TextFilterResult")
		s.text = text
		return r
	end
	function FM.GetNonChatStringForBroadcastAsync(self) return ST[self].text end
	function FM.GetNonChatStringForUserAsync(self) return ST[self].text end
	function FM.GetChatForUserAsync(self) return ST[self].text end
	function M.GetTextSize(_, text, size) return R.Vector2.new(#tostring(text) * (tonumber(size) or 14) * 0.5, tonumber(size) or 14) end
	function M.GetTextBoundsAsync() return R.Vector2.new(100, 14) end
	function M.GetFamilyInfoAsync() return { Name = "Font", Faces = {} } end
	function M.FilterAndTranslateStringAsync(_, text) return text end
end

do
	local M = cls("PolicyService")
	function M.GetPolicyInfoForPlayerAsync()
		yieldApi("policy")
		return {
			AreAdsAllowed = true,
			ArePaidRandomItemsRestricted = false,
			AllowedExternalLinkReferences = {},
			IsPaidItemTradingAllowed = true,
			IsSubjectToChinaPolicies = false,
			IsContentSharingAllowed = true,
			IsEligibleToPurchaseSubscription = true,
		}
	end
	function M.GetPolicyInfoForServerRobloxOnlyAsync() return {} end
	function M.CanViewBrandProjectAsync() return true end
end

do
	local M = cls("BadgeService")
	function M.AwardBadge(_, userId, badgeId)
		yieldApi("badges")
		event("badge_awarded", { userId = userId, badgeId = badgeId })
		return true
	end
	function M.UserHasBadgeAsync() yieldApi("badges"); return false end
	M.UserHasBadge = M.UserHasBadgeAsync
	function M.CheckUserBadgesAsync() yieldApi("badges"); return {} end
	function M.GetBadgeInfoAsync(_, id)
		yieldApi("badges")
		return { Name = "Badge " .. tostring(id), Description = "", IconImageId = 0, IsEnabled = true }
	end
end

do
	local M, _, _, _, E = cls("TeleportService")
	E.TeleportInitFailed, E.LocalPlayerArrivedFromTeleport = true, true
	local function tp(kind)
		return function(_, placeId, players, ...)
			event("teleport", { kind = kind, placeId = placeId })
			yieldApi("teleport")
			return nil
		end
	end
	M.Teleport = tp("Teleport")
	M.TeleportAsync = tp("TeleportAsync")
	M.TeleportToPlaceInstance = tp("TeleportToPlaceInstance")
	M.TeleportToPrivateServer = tp("TeleportToPrivateServer")
	M.TeleportPartyAsync = tp("TeleportPartyAsync")
	M.TeleportToSpawnByName = tp("TeleportToSpawnByName")
	function M.ReserveServer() yieldApi("teleport"); return "reserved-code", "private-id" end
	function M.GetLocalPlayerTeleportData() return nil end
	function M.GetPlayerPlaceInstanceAsync() return false, "", 0, "" end
	function M.SetTeleportGui() end
	function M.GetArrivingTeleportGui() return nil end
	function M.SetTeleportSetting() end
	function M.GetTeleportSetting() return nil end
	local TO = cls("TeleportOptions")
	function TO.SetTeleportData(self, d) ST[self].data = d end
	function TO.GetTeleportData(self) return ST[self].data end
end

do
	local M = cls("InsertService")
	function M.LoadAsset(_, id)
		event("insert_blocked", { assetId = id })
		yieldApi("insert")
		error(("HTTP 403 (Forbidden): asset %s can't be loaded in Arbiter's sandbox"):format(tostring(id)), 2)
	end
	M.LoadAssetVersion = M.LoadAsset
	M.LoadPackageAsset = M.LoadAsset
	function M.GetLatestAssetVersionAsync() return 0 end
	function M.CreateMeshPartAsync() error("CreateMeshPartAsync is not available in Arbiter's sandbox", 2) end
end

do
	local M = cls("PhysicsService")
	local groups = { Default = true }
	function M.RegisterCollisionGroup(_, n) groups[n] = true end
	function M.UnregisterCollisionGroup(_, n) groups[n] = nil end
	function M.IsCollisionGroupRegistered(_, n) return groups[n] == true end
	function M.CollisionGroupSetCollidable() end
	function M.CollisionGroupsAreCollidable() return true end
	function M.GetRegisteredCollisionGroups() return {} end
	function M.CreateCollisionGroup(_, n) groups[n] = true; return 1 end
	function M.SetPartCollisionGroup(_, p, n) p.CollisionGroup = n end
	function M.GetMaxCollisionGroups() return 32 end
	function M.RenameCollisionGroup() end
	function M.GetCollisionGroups() return {} end
	function M.GetCollisionGroupName() return "Default" end
	function M.CollisionGroupContainsPart() return false end
end

do
	local M = cls("GroupService")
	function M.GetGroupInfoAsync(_, id) yieldApi("group"); return { Name = "Group " .. tostring(id), Id = id, Roles = {} } end
	function M.GetGroupsAsync() yieldApi("group"); return {} end
	function M.GetAlliesAsync() return R.emptyPages() end
	function M.GetEnemiesAsync() return R.emptyPages() end
	local SM = cls("SocialService")
	function SM.CanSendGameInviteAsync() return false end
	function SM.PromptGameInvite() end
	local CM = cls("Chat")
	function CM.FilterStringForBroadcast(_, s) return s end
	function CM.FilterStringAsync(_, s) return s end
	function CM.Chat() end
	function CM.CanUserChatAsync() return true end
	local TM = cls("Teams")
	function TM.GetTeams(self) return self:GetChildren() end
	local SC = cls("StarterGui")
	function SC.SetCore() error("SetCore can only be called from a LocalScript", 2) end
	function SC.GetCore() error("GetCore can only be called from a LocalScript", 2) end
	function SC.SetCoreGuiEnabled() end
	function SC.GetCoreGuiEnabled() return true end
	local CP = cls("ContentProvider")
	function CP.PreloadAsync() end
	R.DEFAULTS.ContentProvider.RequestQueueSize = 0
	local AS = cls("AnalyticsService")
	function AS.LogEconomyEvent(_, player, flow, currency, amount, ending, txType, sku)
		event("analytics_economy", { currency = tostring(currency), amount = amount })
	end
	function AS.LogCustomEvent() end
	function AS.LogFunnelStepEvent() end
	function AS.LogOnboardingFunnelStepEvent() end
	function AS.LogProgressionEvent() end
	function AS.FireCustomEvent() end
	function AS.FireLogEvent() end
	local LS = cls("LocalizationService")
	function LS.GetTranslatorForPlayerAsync() error("No translator available", 2) end
	function LS.GetCountryRegionForPlayerAsync() return "US" end
	R.DEFAULTS.LocalizationService.RobloxLocaleId = "en-us"
	local PS = cls("PathfindingService")
	local PM, _, _, PD, PE = cls("Path")
	PE.Blocked = true
	PD.Status = function() return R.Enum.PathStatus.NoPath end
	function PS.CreatePath() return newInstance("Path", "Path") end
	function PS.FindPathAsync() return newInstance("Path", "Path") end
	function PM.ComputeAsync() end
	function PM.GetWaypoints() return {} end
	function PM.CheckOcclusionAsync() return -1 end
	local UIS = cls("UserInputService")
	function UIS.GetKeysPressed() return {} end
	function UIS.IsKeyDown() return false end
	local LogM, _, _, _, LogE = cls("LogService")
	LogE.MessageOut = true
	function LogM.GetLogHistory() return {} end
	local ScM, _, _, _, ScE = cls("ScriptContext")
	ScE.Error = true
	function ScM.SetTimeout() end
	local GS = cls("GuiService")
	function GS.GetGuiInset() return R.Vector2.new(0, 36), R.Vector2.new() end
	function GS.IsTenFootInterface() return false end
	local AvS = cls("AvatarEditorService")
	function AvS.PromptSaveAvatar() end
	local ExN = cls("ExperienceNotificationService")
	function ExN.CanPromptOptInAsync() return false end
	local AdS = cls("AdService")
	function AdS.GetAdAvailabilityNowAsync() return { AdAvailabilityResult = R.Enum.AdAvailabilityResult.NoFill } end
	local VC = cls("VoiceChatService")
	function VC.IsVoiceEnabledForUserIdAsync() return false end
	local TCS = cls("TextChatService")
	function TCS.CanUserChatAsync() return true end
	function TCS.CanUsersChatAsync() return true end
	function TCS.DisplayBubble() end
	R.DEFAULTS.TextChatService.ChatVersion = function() return R.Enum.ChatVersion.TextChatService end
	local SoS = cls("SoundService")
	function SoS.PlayLocalSound() end
	function SoS.SetListener() end
	local Snd, _, _, SndD, SndE = cls("Sound")
	SndE.Ended, SndE.Played, SndE.Loaded, SndE.Paused, SndE.Resumed, SndE.Stopped = true, true, true, true, true, true
	SndD.IsPlaying = false
	SndD.IsLoaded = true
	SndD.TimeLength = 1
	SndD.Volume = 0.5
	SndD.Playing = false
	function Snd.Play(self) ST[self].props.IsPlaying = true end
	function Snd.Stop(self) ST[self].props.IsPlaying = false end
	function Snd.Pause(self) ST[self].props.IsPlaying = false end
	function Snd.Resume(self) ST[self].props.IsPlaying = true end
	local PE2 = cls("ParticleEmitter")
	function PE2.Emit() end
	function PE2.Clear() end
	local AT = cls("Attachment")
	local _, ATG = cls("Attachment")
	ATG.WorldPosition = function(self, s)
		local parent = s.Parent
		local c = s.props.CFrame or IDENT
		if parent and isA(ST[parent].ClassName, "BasePart") then
			return (parent.CFrame * c).Position
		end
		return c.Position
	end
	ATG.Position = function(_, s) return (s.props.CFrame or IDENT).Position end
	ATG.WorldCFrame = function(self, s)
		local parent = s.Parent
		local c = s.props.CFrame or IDENT
		if parent and isA(ST[parent].ClassName, "BasePart") then
			return parent.CFrame * c
		end
		return c
	end
	local HD = cls("HumanoidDescription")
	function HD.GetAccessories() return {} end
	function HD.SetAccessories() end
	function HD.GetEmotes() return {} end
	function HD.SetEmotes() end
	local MPM = cls("MaterialService")
	function MPM.GetMaterialVariant() return nil end
	function MPM.GetBaseMaterialOverride() return "" end
	local StatsM = cls("Stats")
	function StatsM.GetTotalMemoryUsageMb() return 100 end
	function StatsM.GetMemoryUsageMbForTag() return 1 end
	local Lighting = cls("Lighting")
	function Lighting.GetMinutesAfterMidnight(self) return (self.ClockTime or 14) * 60 end
	function Lighting.SetMinutesAfterMidnight(self, m) self.ClockTime = m / 60 end
	function Lighting.GetSunDirection() return v3(0, 1, 0) end
	function Lighting.GetMoonDirection() return v3(0, -1, 0) end
	R.DEFAULTS.Lighting.ClockTime = 14
	R.DEFAULTS.Lighting.TimeOfDay = "14:00:00"
end

return R
