-- Inject only synthetic Studio objects. Do not edit the bundled plugin.
local task = {wait = function() end}
function run:IsEdit() return not self.running end
local script = {Parent = game, Sandboxed = false, Disabled = false}
function script:IsA(name) return name == "LocalScript" or name == "BaseScript" end
function script:GetFullName() return "StarterPlayer.PrivateScript" end
services.Players = {LocalPlayer = {Name = "PrivatePlayer", UserId = 758699998}}
services.Selection = {Get = function() return {script} end}
local writes = 0
services.ScriptEditorService = {
    GetEditorSource = function()
        return [[local privateLabel = ""
for _, element in ipairs(privateItems) do
    privateLabel ..= tostring(element.Name) .. "\n"
end]]
    end,
    UpdateSourceAsync = function() writes += 1 end,
}

-- INSERT PACKAGE HERE

local function control(name, parent)
    for _, item in ipairs(created) do
        if item.Name == name and item.ClassName ~= "ScrollingFrame"
            and (not parent or item.Parent.Name == parent) then
            return item
        end
    end
    error("missing " .. name)
end

local function click(name)
    local button = control(name)
    assert(button.Visible, "hidden " .. name)
    button.MouseButton1Click:fire()
end

local provider = ...
local question = control("Question")
function json:RequestAsync(request)
    requests += 1
    print(encode({preview = question.Text, request = request}))
    return {Success = true, StatusCode = 200, Body = "{}"}
end
function json:JSONDecode()
    return {provider = provider, answer = "Synthetic response."}
end

local function ask(count)
    click("SelectQuestion")
    assert(question.TextEditable == false)
    assert(question.SelectionStart == 1 and question.CursorPosition == #question.Text + 1)
    assert(requests == count)
    control("Code").Text = "ARB-" .. string.rep("0", 32)
    click("ConnectAI")
    assert(requests == count + 1 and control("Code").Text == "")
    assert(control("SendAI").Text == (provider == "MCP" and "Share question" or "Send question"))
    click("SendAI")
    assert(requests == count + 2)
    click("ConnectAI")
    assert(not control("SendAI").Visible)
    click("Return")
end

local function record(fps)
    metrics.FrameTime = 1 / fps
    click("Record")
    for _ = 1, 101 do run.Heartbeat:fire(1/60) end
    click("Record")
end

record(60)
click("Save")
record(50)
click("AskAI")
assert(question.Text:find("60.0", 1, true) and question.Text:find("50.0", 1, true))
ask(0)
run.running = false
click("Optimize")
click("Selected")
click("AskChange")
local explanation = control("Explanation", "Review").Text
assert(#explanation > 0 and question.Text:find(explanation, 1, true))
ask(2)
assert(writes == 0 and writeCount == 1 and requests == 4)
