-- A small stand-in for the Roblox Studio API, enough to load
-- ArbiterPlugin.server.luau in the stock `luau` interpreter and drive it.
-- run.sh concatenates this file, the plugin (wrapped in `loadPlugin`) and
-- plugin.test.luau into one chunk.
--
-- It models behaviour the plugin depends on: instance trees with same-named
-- siblings, plugin settings, script sources, undo recordings, HTTP requests and
-- the output log. It is not a Roblox emulator; anything it does not model is
-- still unverified until the plugin runs in Studio.

local Mock = {}

local function newSignal()
	local signal = { handlers = {} }
	function signal:Connect(fn)
		local conn = { Connected = true }
		self.handlers[conn] = fn
		function conn.Disconnect()
			conn.Connected = false
			signal.handlers[conn] = nil
		end
		return conn
	end
	function signal:Fire(...)
		for _, fn in pairs(self.handlers) do
			fn(...)
		end
	end
	return signal
end
Mock.newSignal = newSignal

local SCRIPT_CLASSES = { Script = true, LocalScript = true, ModuleScript = true }
-- Events are created on first use, like the engine's built-in signals.
local SIGNALS = { MouseButton1Click = true, FocusLost = true, OnServerEvent = true, MouseClick = true }

local function newInstance(className, name)
	local props = {
		Name = name or className,
		ClassName = className,
		children = {},
		changed = {},
		-- GUI layout reads these; the values only need to be plausible.
		AbsoluteSize = { X = 800, Y = 600 },
		AbsolutePosition = { X = 0, Y = 0 },
		TextBounds = { X = 100, Y = 20 },
	}
	local inst = {}
	local methods = {}
	function methods:GetChildren()
		return table.clone(props.children)
	end
	function methods:GetDescendants()
		local out = {}
		local function walk(node)
			for _, child in ipairs(node:GetChildren()) do
				table.insert(out, child)
				walk(child)
			end
		end
		walk(self)
		return out
	end
	function methods:FindFirstChild(childName)
		for _, child in ipairs(props.children) do
			if child.Name == childName then
				return child
			end
		end
		return nil
	end
	function methods:IsA(class)
		if class == className or class == "Instance" then
			return true
		end
		return class == "LuaSourceContainer" and SCRIPT_CLASSES[className] == true
	end
	function methods:GetFullName()
		local parts = {}
		local node = inst
		while node and node.ClassName ~= "DataModel" do
			table.insert(parts, 1, node.Name)
			node = node.Parent
		end
		return table.concat(parts, ".")
	end
	function methods:GetPropertyChangedSignal(prop)
		props.changed[prop] = props.changed[prop] or newSignal()
		return props.changed[prop]
	end
	function methods:Destroy()
		inst.Parent = nil
	end
	setmetatable(inst, {
		__index = function(_, key)
			if methods[key] then
				return methods[key]
			end
			if props[key] == nil and SIGNALS[key] then
				props[key] = newSignal()
			end
			return props[key]
		end,
		__newindex = function(_, key, value)
			if key == "Parent" then
				local old = props.Parent
				if old then
					local siblings = rawget(getmetatable(old), "props").children
					for i, child in ipairs(siblings) do
						if child == inst then
							table.remove(siblings, i)
							break
						end
					end
				end
				props.Parent = value
				if value then
					table.insert(rawget(getmetatable(value), "props").children, inst)
				end
				return
			end
			local old = props[key]
			props[key] = value
			if old ~= value and props.changed[key] then
				props.changed[key]:Fire()
			end
		end,
		props = props,
	})
	if SCRIPT_CLASSES[className] then
		props.Source = ""
	end
	return inst
end
Mock.newInstance = newInstance

-- Builds a fresh Studio: services, settings and recorders. `opts.settings`
-- seeds plugin settings, `opts.widgetEnabled` restores the widget open.
function Mock.newStudio(opts)
	opts = opts or {}
	local studio = {
		settings = table.clone(opts.settings or {}),
		requests = {},
		responses = {},
		postResponses = {},
		encoded = {},
		decoded = {},
		recordings = {},
		recordingBlocked = false,
		beforeUpdate = nil,
		spawned = {},
		delayed = {},
	}

	local game = newInstance("DataModel", "PetPlaza")
	rawget(getmetatable(game), "props").PlaceId = 0
	local services = {}
	local function service(className)
		local s = newInstance(className)
		s.Parent = game
		services[className] = s
		return s
	end
	local workspace = service("Workspace")
	service("ReplicatedStorage")
	service("ServerScriptService")
	local starterPlayer = service("StarterPlayer")
	newInstance("StarterPlayerScripts").Parent = starterPlayer

	local nextKey = 0
	local http = {}
	function http:JSONEncode(value)
		nextKey += 1
		local key = "json#" .. nextKey
		studio.encoded[key] = value
		return key
	end
	function http:JSONDecode(text)
		local value = studio.decoded[text]
		if value == nil then
			error("mock JSONDecode: unknown body " .. tostring(text))
		end
		return value
	end
	function http:GenerateGUID(_wrap)
		nextKey += 1
		return string.format("0000%04d-aaaa-bbbb-cccc-dddddddddddd", nextKey)
	end
	function http:RequestAsync(options)
		table.insert(studio.requests, options)
		local queue = if options.Method == "GET" then studio.responses else studio.postResponses
		local handler = table.remove(queue, 1)
		if handler == nil then
			return { Success = true, StatusCode = 204, StatusMessage = "No Content", Headers = {}, Body = "" }
		end
		return handler(options)
	end
	services.HttpService = http

	local chs = {}
	local nextRecording = 0
	function chs:TryBeginRecording(name, _display)
		if studio.recordingBlocked then
			return nil
		end
		nextRecording += 1
		local id = name .. "#" .. nextRecording
		studio.recordings[id] = "open"
		return id
	end
	function chs:FinishRecording(id, operation)
		assert(studio.recordings[id] == "open", "FinishRecording on a recording that is not open: " .. tostring(id))
		studio.recordings[id] = operation
	end
	services.ChangeHistoryService = chs

	local ses = {}
	function ses:GetEditorSource(script)
		return script.Source
	end
	function ses:UpdateSourceAsync(script, callback)
		if studio.beforeUpdate then
			studio.beforeUpdate(script)
		end
		local newSource = callback(script.Source)
		if newSource ~= nil then
			script.Source = newSource
		end
	end
	services.ScriptEditorService = ses

	local run = {}
	function run:IsEdit()
		return opts.playtest ~= true
	end
	function run:IsServer()
		return true
	end
	function run:IsClient()
		return false
	end
	function run:IsStudio()
		return true
	end
	function run:IsRunning()
		return false
	end
	function run:IsRunMode()
		return false
	end
	run.Heartbeat = newSignal()
	function run:GetPropertyChangedSignal(_prop)
		return newSignal()
	end
	services.RunService = run

	local log = { MessageOut = newSignal() }
	services.LogService = log
	services.Players = {
		LocalPlayer = nil,
		GetPlayers = function()
			return {}
		end,
	}
	services.ProximityPromptService = { PromptTriggered = newSignal() }

	function game:GetService(name)
		return services[name] or error("mock: no service " .. name)
	end

	local widget = newInstance("DockWidgetPluginGui", "ArbiterWorkbench")
	rawget(getmetatable(widget), "props").Enabled = opts.widgetEnabled == true
	local button = { Click = newSignal(), active = false }
	function button:SetActive(on)
		self.active = on
	end
	local pluginObj = { Unloading = newSignal() }
	function pluginObj:CreateToolbar(_name)
		return {
			CreateButton = function()
				return button
			end,
		}
	end
	function pluginObj:CreateDockWidgetPluginGuiAsync(_id, _info)
		return widget
	end
	function pluginObj:GetSetting(key)
		return studio.settings[key]
	end
	function pluginObj:SetSetting(key, value)
		if type(value) == "table" then
			value = table.clone(value)
		end
		studio.settings[key] = value
	end

	local taskLib = {}
	function taskLib.spawn(fn)
		local co = coroutine.create(fn)
		table.insert(studio.spawned, co)
		local ok, err = coroutine.resume(co)
		if not ok then
			error(err)
		end
		return co
	end
	function taskLib.wait(_seconds)
		coroutine.yield()
		return 0
	end
	function taskLib.delay(_seconds, fn)
		table.insert(studio.delayed, fn)
	end

	local anyEnum = setmetatable({}, {
		__index = function(self, _key)
			return self
		end,
	})
	local enum = setmetatable({
		FinishRecordingOperation = { Commit = "Commit", Cancel = "Cancel" },
	}, {
		__index = function()
			return anyEnum
		end,
	})
	local ctor = { new = function() return {} end, fromRGB = function() return {} end }

	studio.game = game
	studio.workspace = workspace
	studio.plugin = pluginObj
	studio.widget = widget
	studio.button = button
	studio.services = services
	studio.task = taskLib
	studio.Instance = {
		new = function(className, parent)
			local inst = newInstance(className)
			if parent then
				inst.Parent = parent
			end
			return inst
		end,
	}
	studio.Enum = enum
	studio.ctor = ctor

	-- Resumes every live poll loop once (one poll each).
	function studio:tick()
		for _, co in ipairs(self.spawned) do
			if coroutine.status(co) == "suspended" then
				local ok, err = coroutine.resume(co)
				if not ok then
					error(err)
				end
			end
		end
	end

	function studio:liveLoops()
		local n = 0
		for _, co in ipairs(self.spawned) do
			if coroutine.status(co) ~= "dead" then
				n += 1
			end
		end
		return n
	end

	-- Queues the next GET /next-command answer.
	function studio:queueCommand(cmd)
		nextKey += 1
		local key = "cmd#" .. nextKey
		self.decoded[key] = cmd
		table.insert(self.responses, function()
			return { Success = true, StatusCode = 200, StatusMessage = "OK", Headers = {}, Body = key }
		end)
	end

	-- Queues the next answer to a poll (GET) or to a POST.
	function studio:queueResponse(fn)
		table.insert(self.responses, fn)
	end

	function studio:queuePostResponse(fn)
		table.insert(self.postResponses, fn)
	end

	-- Decoded bodies of requests sent to `path`, oldest first.
	function studio:posts(path)
		local out = {}
		for _, req in ipairs(self.requests) do
			if string.sub(req.Url, -#path) == path then
				if req.Body then
					table.insert(out, self.encoded[req.Body] or req.Body)
				else
					table.insert(out, req)
				end
			end
		end
		return out
	end

	function studio:addScript(path, className, source)
		local node = game
		local segments = string.split(path, "/")
		for i, segment in ipairs(segments) do
			if i == #segments then
				local s = newInstance(className, segment)
				s.Source = source
				s.Parent = node
				return s
			end
			local child = node:FindFirstChild(segment)
			if not child then
				child = newInstance("Folder", segment)
				child.Parent = node
			end
			node = child
		end
		error("empty path")
	end

	return studio
end

return Mock
