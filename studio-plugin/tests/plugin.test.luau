-- Behaviour tests for ArbiterPlugin.server.luau against mock-studio.luau.
-- Run with studio-plugin/tests/run.sh path/to/luau

local failures = 0
local passed = 0

local function test(name, fn)
	local ok, err = pcall(fn)
	if ok then
		passed += 1
		print("ok   " .. name)
	else
		failures += 1
		print("FAIL " .. name .. "\n     " .. tostring(err))
	end
end

local function eq(actual, expected, what)
	if actual ~= expected then
		error((what or "value") .. ": expected " .. tostring(expected) .. ", got " .. tostring(actual), 2)
	end
end

local function contains(haystack, needle, what)
	if type(haystack) ~= "string" or not string.find(haystack, needle, 1, true) then
		error((what or "text") .. ": expected to contain '" .. needle .. "', got " .. tostring(haystack), 2)
	end
end

local function boot(opts)
	local studio = Mock.newStudio(opts)
	loadPlugin(
		studio.game,
		studio.workspace,
		studio.plugin,
		studio.task,
		studio.Instance,
		studio.Enum,
		studio.ctor,
		studio.ctor,
		studio.ctor,
		studio.ctor
	)
	-- The widget nests its controls, so find them by instance name.
	local function named(name)
		for _, c in ipairs(studio.widget:GetDescendants()) do
			if c.Name == name then
				return c
			end
		end
		error("no " .. name)
	end
	studio.status = function()
		return named("Status").Text
	end
	studio.tokenBox = function()
		return named("Token")
	end
	studio.pair = function(token)
		named("Token").Text = token
		named("Pair").MouseButton1Click:Fire()
	end
	return studio
end

-- Boots a plugin with the widget open, pairs it, and clears the recorded requests.
local function paired()
	local studio = boot({ widgetEnabled = true })
	studio.pair("tok")
	table.clear(studio.requests)
	return studio
end

local function lastAck(studio)
	local acks = studio:posts("/api/studio/ack")
	return acks[#acks], #acks
end

local SHOP = "local x = 1\nreturn x\n"
local PATCHED = "local x = 2\nreturn x\n"

-- Polling and connection state -------------------------------------------------

test("a remembered token waits for Pair before any request", function()
	local studio = boot({ settings = { ArbiterSessionToken = "tok" }, widgetEnabled = true })
	eq(studio.tokenBox().Text, "tok", "token filled in")
	eq(studio:liveLoops(), 0, "no poll loop before Pair")
	eq(#studio.requests, 0, "no requests before Pair")
	studio.pair("tok")
	eq(studio:liveLoops(), 1, "poll loops")
	eq(#studio:posts("/api/studio/next-command"), 1, "first poll")
	eq(studio.requests[1].Headers.Authorization, "Bearer tok", "auth header")
	eq(studio.button.active, true, "toolbar button active")
end)

test("closed widget does not poll; toolbar opens it and closing stops the loop", function()
	local studio = boot()
	studio.pair("tok")
	eq(#studio.requests, 0, "no polls while closed")
	studio.button.Click:Fire()
	eq(studio:liveLoops(), 1, "loop after opening")
	studio.widget.Enabled = false
	studio:tick()
	eq(studio:liveLoops(), 0, "loop exits after closing")
	eq(studio.button.active, false, "toolbar button inactive")
end)

test("a widget reopened without the toolbar resumes polling for a paired token", function()
	local studio = paired()
	studio.widget.Enabled = false
	studio:tick()
	eq(studio:liveLoops(), 0, "loop exits after closing")
	studio.widget.Enabled = true
	eq(studio:liveLoops(), 1, "loop after reopening")
end)

test("reopening quickly never runs two poll loops", function()
	local studio = paired()
	studio.widget.Enabled = false
	studio.widget.Enabled = true
	studio:tick()
	eq(studio:liveLoops(), 1, "loops")
end)

test("offline, then 401, then reachable updates the status", function()
	local studio = paired()
	studio:queueResponse(function()
		error("connect failed")
	end)
	studio:tick()
	contains(studio.status(), "[OFFLINE]")
	studio:queueResponse(function()
		return { Success = false, StatusCode = 401, StatusMessage = "Unauthorized", Headers = {}, Body = "" }
	end)
	studio:tick()
	contains(studio.status(), "[AUTH]")
	studio:tick()
	contains(studio.status(), "[CONNECTED]")
end)

test("pairing trims the token and stores it", function()
	local studio = boot()
	studio.pair("  abc  ")
	eq(studio.settings.ArbiterSessionToken, "abc", "stored token")
end)

-- apply_patch ----------------------------------------------------------------

test("verified patch applies, commits one recording and acks verified", function()
	local studio = paired()
	local shop = studio:addScript("ServerScriptService/Economy/ShopHandler", "Script", SHOP)
	studio:queueCommand({
		id = 42,
		action = "apply_patch",
		roblox_path = "ServerScriptService/Economy/ShopHandler",
		patched_source = PATCHED,
		original_source = string.gsub(SHOP, "\n", "\r\n"),
	})
	studio:tick()
	eq(shop.Source, PATCHED, "source")
	local ack = lastAck(studio)
	eq(ack.id, 42, "ack id")
	eq(ack.applied, true, "applied")
	eq(ack.verified, true, "verified")
	local commits = 0
	for _, op in pairs(studio.recordings) do
		eq(op, "Commit", "recording")
		commits += 1
	end
	eq(commits, 1, "recordings")
	contains(studio.status(), "[OK]")
end)

test("verified patch picks the matching one of two same-named scripts", function()
	local studio = paired()
	local other = studio:addScript("ServerScriptService/Shop", "Script", "print('other')\n")
	local shop = studio:addScript("ServerScriptService/Shop", "Script", SHOP)
	studio:queueCommand({
		id = 1,
		action = "apply_patch",
		roblox_path = "ServerScriptService/Shop",
		patched_source = PATCHED,
		original_source = SHOP,
	})
	studio:tick()
	eq(shop.Source, PATCHED, "matching script")
	eq(other.Source, "print('other')\n", "sibling untouched")
end)

test("verified patch refuses a script edited since the scan", function()
	local studio = paired()
	local shop = studio:addScript("ServerScriptService/Shop", "Script", "-- edited\n" .. SHOP)
	studio:queueCommand({
		id = 2,
		action = "apply_patch",
		roblox_path = "ServerScriptService/Shop",
		patched_source = PATCHED,
		original_source = SHOP,
	})
	studio:tick()
	eq(shop.Source, "-- edited\n" .. SHOP, "source unchanged")
	local ack = lastAck(studio)
	eq(ack.applied, false, "applied")
	eq(ack.verified, false, "verified")
	contains(ack.message, "changed since the scan")
end)

test("an edit racing the patch cancels it and its recording", function()
	local studio = paired()
	local shop = studio:addScript("ServerScriptService/Shop", "Script", SHOP)
	studio.beforeUpdate = function(script)
		script.Source = "-- typed meanwhile\n" .. SHOP
	end
	studio:queueCommand({
		id = 3,
		action = "apply_patch",
		roblox_path = "ServerScriptService/Shop",
		patched_source = PATCHED,
		original_source = SHOP,
	})
	studio:tick()
	eq(shop.Source, "-- typed meanwhile\n" .. SHOP, "source")
	contains(lastAck(studio).message, "changed while patching")
	for _, op in pairs(studio.recordings) do
		eq(op, "Cancel", "recording")
	end
end)

test("unverified patch applies to a single script and says UNVERIFIED", function()
	local studio = paired()
	local shop = studio:addScript("ServerScriptService/Shop", "Script", SHOP)
	studio:queueCommand({ id = 4, action = "apply_patch", roblox_path = "ServerScriptService/Shop", patched_source = PATCHED })
	studio:tick()
	eq(shop.Source, PATCHED, "source")
	local ack = lastAck(studio)
	eq(ack.applied, true, "applied")
	eq(ack.verified, false, "verified")
	contains(ack.message, "UNVERIFIED")
	contains(studio.status(), "[OK, UNVERIFIED]")
end)

test("unverified patch refuses an ambiguous path", function()
	local studio = paired()
	studio:addScript("ServerScriptService/Shop", "Script", SHOP)
	studio:addScript("ServerScriptService/Shop", "Script", SHOP)
	studio:queueCommand({ id = 5, action = "apply_patch", roblox_path = "ServerScriptService/Shop", patched_source = PATCHED })
	studio:tick()
	contains(lastAck(studio).message, "Ambiguous path")
end)

test("patch is refused when Studio cannot start an undo recording", function()
	local studio = paired()
	local shop = studio:addScript("ServerScriptService/Shop", "Script", SHOP)
	studio.recordingBlocked = true
	studio:queueCommand({
		id = 6,
		action = "apply_patch",
		roblox_path = "ServerScriptService/Shop",
		patched_source = PATCHED,
		original_source = SHOP,
	})
	studio:tick()
	eq(shop.Source, SHOP, "source")
	eq(lastAck(studio).applied, false, "applied")
	contains(lastAck(studio).message, "busy")
end)

test("a file path from a Rojo scan gets a clear refusal", function()
	local studio = paired()
	studio:queueCommand({
		id = 7,
		action = "apply_patch",
		roblox_path = "src/server/Shop.server.luau",
		patched_source = PATCHED,
		original_source = SHOP,
	})
	studio:tick()
	contains(lastAck(studio).message, "Not a DataModel path")
end)

test("malformed apply_patch commands are refused with an ack", function()
	local studio = paired()
	local shop = studio:addScript("ServerScriptService/Shop", "Script", SHOP)
	studio:queueCommand({ id = 8, action = "apply_patch", roblox_path = "ServerScriptService/Shop" })
	studio:queueCommand({
		id = 9,
		action = "apply_patch",
		roblox_path = "ServerScriptService/Shop",
		patched_source = PATCHED,
		original_source = 12,
	})
	studio:tick()
	studio:tick()
	local acks = studio:posts("/api/studio/ack")
	eq(#acks, 2, "acks")
	eq(acks[1].id, 8, "first id")
	eq(acks[1].applied, false, "first applied")
	contains(acks[1].message, "Malformed apply_patch")
	eq(acks[2].id, 9, "second id")
	contains(acks[2].message, "original_source must be a string")
	eq(shop.Source, SHOP, "source")
end)

test("unknown actions get no ack", function()
	local studio = paired()
	studio:queueCommand({ id = 10, action = "format_disk" })
	studio:tick()
	eq(#studio:posts("/api/studio/ack"), 0, "acks")
end)

-- Harnesses and nonces -----------------------------------------------------------

local HARNESS = 'local ARBITER_NONCE = "__ARBITER_NONCE__"\nprint(ARBITER_NONCE)\n'

local function installedNonce(script)
	return string.match(script.Source, 'ARBITER_NONCE = "([^"]+)"')
end

local function harnessScript(studio, parentPath, name)
	local node = studio.game
	for segment in string.gmatch(parentPath .. "/" .. name, "[^/]+") do
		node = node:FindFirstChild(segment)
		assert(node, "missing " .. segment)
	end
	return node
end

test("each install gets a fresh nonce and only the newest is forwarded", function()
	local studio = paired()
	studio:queueCommand({ id = 20, action = "run_redteam_harness", harness_luau = HARNESS })
	studio:tick()
	local harness = harnessScript(studio, "StarterPlayer/StarterPlayerScripts", "ArbiterRedTeamHarness")
	eq(harness.ClassName, "LocalScript", "class")
	local first = installedNonce(harness)
	assert(first and first ~= "__ARBITER_NONCE__", "nonce substituted")
	eq(lastAck(studio).applied, true, "ack")

	studio:queueCommand({ id = 21, action = "run_redteam_harness", harness_luau = HARNESS })
	studio:tick()
	local second = installedNonce(harness)
	assert(second ~= first, "second install has a new nonce")
	eq(#harnessScript(studio, "StarterPlayer", "StarterPlayerScripts"):GetChildren(), 1, "script reused")

	local log = studio.services.LogService.MessageOut
	log:Fire("[Arbiter RedTeam:" .. first .. "] RESULTS_JSON={\"old\":true}")
	eq(#studio:posts("/api/studio/redteam-result"), 0, "old nonce ignored")
	log:Fire("[Arbiter RedTeam:" .. second .. "] RESULTS_JSON={\"ok\":true}")
	local posted = studio:posts("/api/studio/redteam-result")
	eq(#posted, 1, "posted")
	eq(posted[1], "{\"ok\":true}", "body")
	log:Fire("[Arbiter RedTeam:" .. second .. "] RESULTS_JSON={\"forged\":true}")
	eq(#studio:posts("/api/studio/redteam-result"), 1, "replay ignored")
end)

test("only lines that start with the harness prefix are forwarded", function()
	local studio = paired()
	studio:queueCommand({ id = 22, action = "run_explorer_harness", harness_luau = HARNESS })
	studio:tick()
	local nonce = installedNonce(harnessScript(studio, "StarterPlayer/StarterPlayerScripts", "ArbiterExplorerHarness"))
	local log = studio.services.LogService.MessageOut
	log:Fire("spoof [Arbiter RedTeam:" .. nonce .. "] TRACE_JSON={}")
	eq(#studio:posts("/api/studio/trace"), 0, "embedded prefix ignored")
	log:Fire("[Arbiter RedTeam:" .. nonce .. "] TRACE_JSON={\"events\":[]}")
	eq(studio:posts("/api/studio/trace")[1], "{\"events\":[]}", "trace body")
	contains(studio.status(), "[EXPLORE]")
end)

test("nonces of the three harness slots are all accepted and persisted", function()
	local studio = paired()
	studio:queueCommand({ id = 23, action = "run_redteam_harness", harness_luau = HARNESS })
	studio:queueCommand({ id = 24, action = "run_collusion_harness", harness_luau = HARNESS })
	studio:tick()
	studio:tick()
	local collusion = harnessScript(studio, "ServerScriptService", "ArbiterCollusionHarness")
	eq(collusion.ClassName, "Script", "collusion class")
	local stored = studio.settings.ArbiterHarnessNonces
	eq(stored.collusion, installedNonce(collusion), "stored collusion nonce")
	assert(stored.redteam and stored.redteam ~= stored.collusion, "redteam nonce stored separately")

	-- A playtest starts a fresh plugin copy that reads the stored nonces.
	local playCopy = boot({ settings = studio.settings, playtest = true })
	playCopy.services.LogService.MessageOut:Fire("[Arbiter RedTeam:" .. stored.redteam .. "] RESULTS_JSON={}")
	playCopy.services.LogService.MessageOut:Fire("[Arbiter RedTeam:" .. stored.collusion .. "] RESULTS_JSON={}")
	eq(#playCopy:posts("/api/studio/redteam-result"), 2, "both forwarded")
end)

test("a failed delivery does not use up the nonce", function()
	local studio = paired()
	studio:queueCommand({ id = 25, action = "run_redteam_harness", harness_luau = HARNESS })
	studio:tick()
	local nonce = installedNonce(harnessScript(studio, "StarterPlayer/StarterPlayerScripts", "ArbiterRedTeamHarness"))
	local line = "[Arbiter RedTeam:" .. nonce .. "] RESULTS_JSON={}"
	studio:queuePostResponse(function()
		error("app closed")
	end)
	studio.services.LogService.MessageOut:Fire(line)
	contains(studio.status(), "not delivered")
	studio.services.LogService.MessageOut:Fire(line)
	eq(#studio:posts("/api/studio/redteam-result"), 2, "retried")
	contains(studio.status(), "[REDTEAM]")
end)

test("a harness without the nonce marker installs with a warning", function()
	local studio = paired()
	studio:queueCommand({ id = 26, action = "run_redteam_harness", harness_luau = "print('hi')" })
	studio:tick()
	local ack = lastAck(studio)
	eq(ack.applied, true, "applied")
	contains(ack.message, "no __ARBITER_NONCE__ marker")
	eq(ack.verified, nil, "no verified field for harnesses")
end)

test("malformed harness command is refused with an ack", function()
	local studio = paired()
	studio:queueCommand({ id = 27, action = "run_redteam_harness" })
	studio:tick()
	local ack = lastAck(studio)
	eq(ack.id, 27, "id")
	eq(ack.applied, false, "applied")
	contains(ack.message, "harness_luau must be a string")
end)

test("legacy shared nonce works until every slot is reinstalled", function()
	local studio = boot({
		settings = { ArbiterRedTeamNonce = "legacy-nonce" },
		widgetEnabled = true,
	})
	studio.pair("tok")
	local log = studio.services.LogService.MessageOut
	log:Fire("[Arbiter RedTeam:legacy-nonce] RESULTS_JSON={}")
	eq(#studio:posts("/api/studio/redteam-result"), 1, "legacy forwarded")
	for i, action in ipairs({ "run_redteam_harness", "run_explorer_harness" }) do
		studio:queueCommand({ id = 30 + i, action = action, harness_luau = HARNESS })
		studio:tick()
	end
	eq(studio.settings.ArbiterRedTeamNonce, "legacy-nonce", "kept while a slot is still old")
	studio:queueCommand({ id = 33, action = "run_collusion_harness", harness_luau = HARNESS })
	studio:tick()
	eq(studio.settings.ArbiterRedTeamNonce, nil, "legacy setting cleared")
	local fresh = boot({ settings = studio.settings })
	fresh.services.LogService.MessageOut:Fire("[Arbiter RedTeam:legacy-nonce] RESULTS_JSON={}")
	eq(#fresh:posts("/api/studio/redteam-result"), 0, "legacy no longer accepted")
end)

test("no token means harness output is not forwarded", function()
	local studio = boot({ settings = { ArbiterHarnessNonces = { redteam = "n1" } }, playtest = true })
	studio.services.LogService.MessageOut:Fire("[Arbiter RedTeam:n1] RESULTS_JSON={}")
	eq(#studio.requests, 0, "requests")
end)

test("in edit mode a remembered token forwards nothing until Pair", function()
	local studio = boot({ settings = { ArbiterSessionToken = "tok", ArbiterHarnessNonces = { redteam = "n1" } } })
	studio.services.LogService.MessageOut:Fire("[Arbiter RedTeam:n1] RESULTS_JSON={}")
	eq(#studio.requests, 0, "requests")
end)

test("unloading stops polling and the log listener", function()
	local studio = paired()
	studio:queueCommand({ id = 40, action = "run_redteam_harness", harness_luau = HARNESS })
	studio:tick()
	local nonce = installedNonce(harnessScript(studio, "StarterPlayer/StarterPlayerScripts", "ArbiterRedTeamHarness"))
	studio.plugin.Unloading:Fire()
	studio.services.LogService.MessageOut:Fire("[Arbiter RedTeam:" .. nonce .. "] RESULTS_JSON={}")
	eq(#studio:posts("/api/studio/redteam-result"), 0, "results")
	studio:tick()
	eq(studio:liveLoops(), 0, "poll loops")
end)

print(string.format("\n%d passed, %d failed", passed, failures))
if failures > 0 then
	error("plugin tests failed", 0)
end
