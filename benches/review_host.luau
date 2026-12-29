-- Used by benches/review.py with a real local bundle in a synthetic host.
local yields, bulk = 0, false
local task = {wait = function() yields += 1 end}
local edits = 0
local original = [[local item = script.Parent
if table.find(workspace:GetDescendants(), item) then
	print(item)
end
]]
local source = original
local testScript = {Parent=game, Sandboxed=false, Disabled=false, path="StarterPlayer.StarterPlayerScripts.Widget"}
function testScript:GetFullName() return self.path end
function testScript:IsA(class) return class == "BaseScript" or class == "LocalScript" end
local selection = {testScript}
services.Selection = {Get=function() return selection end}
function game:QueryDescendants(selector)
	assert(selector == "BaseScript")
	return if bulk then table.create(513, testScript) else {testScript}
end
function run:IsEdit() return not run.running end
run.running = false
local failHistory, retry, errorReading = false, false, false
local history, reads = {}, 0
services.ChangeHistoryService = {
	TryBeginRecording=function() return if failHistory then nil else "recording" end,
	FinishRecording=function(_, id, outcome)
		assert(id == "recording")
		table.insert(history, outcome)
	end,
}
services.ScriptEditorService = {
	GetEditorSource=function(_, target)
		reads += 1
		if errorReading then error("permission denied") end
		assert(target == testScript)
		return source
	end,
	UpdateSourceAsync=function(_, target, fn)
		assert(target == testScript)
		local change = fn(source)
		if retry then
			source ..= "-- editor changed the buffer"
			change = fn(source)
		end
		if change then edits += 1 source = change end
	end,
}

-- INSERT BUNDLE HERE

local function control(name, class)
	for _, object in ipairs(created) do
		if object.Name == name and object.ClassName == (class or "TextButton") then return object end
	end
	error("missing control "..name)
end
local function click(name)
	local item = control(name)
	assert(item.Visible, name.." hidden")
	item.MouseButton1Click:fire()
end
local function preview()
	click("Selected")
	assert(control("Apply").Visible)
	assert(control("Original", "TextLabel").Text:find("table.find", 1, true))
	assert(control("Proposed", "TextLabel").Text:find("IsDescendantOf", 1, true))
end
assert(reads == 0 and edits == 0)
click("Optimize")
assert(not scroll.Visible and control("Optimize", "ScrollingFrame").Visible and reads == 0)
click("Find")
assert(control("Apply").Visible and source == original and reads == 1 and edits == 0)
click("Back")
assert(scroll.Visible and edits == 0)
click("Optimize")
selection = {}
click("Selected")
assert(not control("Apply").Visible)
selection = {testScript}
for _, key in ipairs({"Disabled", "Sandboxed"}) do
	testScript[key] = true
	click("Selected")
	assert(not control("Apply").Visible and reads == 1)
	testScript[key] = false
end
errorReading = true
click("Selected")
assert(not control("Apply").Visible)
errorReading = false
source = string.rep("a", 131073)
click("Selected")
assert(not control("Apply").Visible)
bulk = true
source = "print(1)"
click("Find")
assert(yields >= 32 and not control("Apply").Visible)
bulk = false
source = original
preview()
run.running = true
click("Apply")
assert(source == original and not control("Apply").Visible)
run.running = false
preview()
source ..= "-- in progress"
click("Apply")
assert(source ~= original and edits == 0)
source = original
preview()
testScript.path = "A.Different.Path"
click("Apply")
assert(#history == 0 and edits == 0)
testScript.Parent = {Parent=game, Sandboxed=false}
preview()
testScript.Parent = {Parent=game, Sandboxed=false} -- different object at the same path
click("Apply")
assert(#history == 0 and edits == 0)
preview()
failHistory = true
click("Apply")
assert(#history == 0 and edits == 0)
failHistory = false
preview()
retry = true
click("Apply")
assert(source == original.."-- editor changed the buffer")
assert(history[1] == "Cancel" and edits == 0)
retry = false
source = original
preview()
click("Apply")
assert(source:find("item:IsDescendantOf(workspace)", 1, true) and edits == 1 and history[2] == "Commit")
local changed = source
source ..= "-- new work"
click("Restore")
assert(source == changed.."-- new work" and edits == 1)
source = changed
click("Back")
click("Optimize")
click("Restore")
assert(source == original and edits == 2 and history[3] == "Commit")
assert(not control("Restore").Visible and writeCount == 0 and requests == 0)
-- A successful write followed by a read failure can still be restored.
local realUpdate = services.ScriptEditorService.UpdateSourceAsync
services.ScriptEditorService.UpdateSourceAsync = function(self, target, callback)
	realUpdate(self, target, callback)
	errorReading = true
end
preview()
click("Apply")
assert(source == changed and edits == 3 and history[4] == "Commit")
assert(control("Restore").Visible)
errorReading = false
services.ScriptEditorService.UpdateSourceAsync = realUpdate
click("Restore")
assert(source == original and edits == 4 and history[5] == "Commit")
print("Mock Studio preview, eligibility, apply, edit conflicts and restore passed.")

-- Full release bundle, in build order. Execute only fixed test inputs.
if #optimizationRule == 5 then
	local fixtures = {
		[[local label = ""
for _, item in ipairs(items) do
    label ..= tostring(item.Name) .. "\n"
end]],
		[[local newest = {}
for _, card in ipairs(cards) do
    table.insert(newest, 1, card)
end]],
		[[local enemies = workspace:WaitForChild("Enemies")
if #enemies:GetChildren() == 0 then
    showNextWave()
end]],
		[[local out = {}
for _, item in ipairs(items) do
    if not table.find(out, item) then
        table.insert(out, item)
    end
end]],
	}
	for n, input in ipairs(fixtures) do
		source = input
		click("Selected")
		assert(control("Apply").Visible, "missing rule " .. n)
		click("AskChange")
		local text = control("Question", "TextBox").Text
		assert(text:find("Roblox playtest.", 1, true))
		for _, private in ipairs({testScript.path, "showNextWave", "newest", "item.Name", "table.find("}) do
			assert(not text:find(private, 1, true))
		end
		click("Return")
		click("Apply")
		assert(source ~= input and loadstring(source))
		click("Restore")
		assert(source == input)
	end
	source = fixtures[3] .. "\n" .. fixtures[2]
	click("Selected")
	local first = control("Original", "TextLabel").Text
	click("Next")
	assert(control("Original", "TextLabel").Text ~= first)
	assert(requests == 0 and writeCount == 0)
	print("All five edit flows, question privacy and multiple matches passed.")
end
if loadModule then
	click("Back")
	run.running = true
	metrics.PhysicsStepTime = 0.005
	metrics.SceneDrawcallCount = 125
	click("Record")
	for _ = 1, 101 do run.Heartbeat:fire(1/60) end
	click("Record")
	assert(latestLoad.checks == 3 and latestLoad.physicsMs.high == 5 and latestLoad.scene.low == 125)
	click("Record")
	assert(not control("Work").Visible and not control("Export").Visible)
	run.Heartbeat:fire(1/60)
	run.Heartbeat:fire(0/0)
	click("Work")
	click("ActivityBack")
	assert(scroll.Visible and requests == 0 and writeCount == 0)
	print("Game activity samples and navigation passed.")
end

-- A proposed change has no measured impact. Do not attach unrelated runs.
if not run.running then
	click("Back")
	run.running = true
	click("Record")
	for _ = 1, 101 do run.Heartbeat:fire(1/60) end
	click("Record")
end
click("Save")
click("Record")
for _ = 1, 101 do run.Heartbeat:fire(1/30) end
click("Record")
local question = control("Question", "TextBox")
click("AskAI")
assert(question.Text:find("Before", 1, true) and question.Text:find("After", 1, true))
click("Return")
run.running = false
source = original
click("Optimize")
click("Selected")
click("AskChange")
assert(question.Text:find("Possible change", 1, true))
assert(not question.Text:find("Before", 1, true) and not question.Text:find("After", 1, true))
assert(not question.Text:find("100 updates", 1, true) and requests == 0)
print("Unrelated playtests excluded from suggested change questions.")
