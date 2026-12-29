local function ctrl(name, class)
	for _,v in ipairs(created) do
		if v.Name==name and v.ClassName==(class or "TextButton") then return v end
	end
	error("missing role "..name)
end
local function click(name)
	local obj=ctrl(name)
	assert(obj.Visible,"hidden "..name)
	obj.MouseButton1Click:fire()
end
local access=ctrl("Code","TextBox")
local question=ctrl("Question","TextBox")
local answer=ctrl("Answer","TextLabel")
local send=ctrl("SendAI")
local connect=ctrl("ConnectAI")
local status=ctrl("Progress","TextLabel")
local fake="ARB-" .. string.rep("1",32)
local selectedProvider = "OpenAI"
local adverse = nil
local sent=0
local token='test-only-credential'
function json:JSONDecode(raw)
	if raw=="connect" then return {provider=selectedProvider,remaining=10} end
	if raw=="answer" then return {answer="Safe response.",remaining=9} end
	if raw=="expired" then return {} end
	error("Bad response")
end
function json:RequestAsync(req)
	assert(req.Headers['X-Arbiter-Code']==fake)
	assert(req.Headers['Content-Type']=='application/json')
	assert(req.Method=='POST')
	assert(not req.Body:find(token,1,true) and not req.Body:find("mock-token",1,true))
	assert(not req.Body:find("mock-nonce",1,true) and not req.Body:find(fake,1,true))
	requests+=1
	local pair=req.Url=="http://127.0.0.1:49123/connect"
	local content="connect"
	if pair then
		assert(req.Body=="{}")
	else
		assert(req.Url=="http://127.0.0.1:49123/advice")
		assert(req.Body==encode({question=question.Text}))
		assert(question.Text:find("Before",1,true))
		assert(question.Text:find("After",1,true))
		sent+=1
		content="answer"
	end
	if adverse=="disconnect" then click("ConnectAI")
	elseif adverse=="back" then click("Return")
	elseif adverse=="close" then panel.Enabled=false enabledChanged:fire()
	elseif adverse=="duplicate" then send.MouseButton1Click:fire()
	elseif adverse=="error" then error(token)
	elseif adverse=="malformed" then content="malformed"
	elseif adverse=="large" then content=string.rep("x",13000)
	elseif adverse=="expire" then return {Success=false,StatusCode=410,Body="expired"}
	elseif adverse=="retry" then return {Success=false,StatusCode=429,Body="expired"}
	end
	return {Success=true,StatusCode=200,Body=content}
end
local function capture(fps,dt)
	metrics.FrameTime=1/fps
	click("Record")
	run.Heartbeat:fire(dt)
	for _=1,100 do run.Heartbeat:fire(dt) end
	click("Record")
	assert(currentSample.fps)
end
capture(60,1/60)
click("Save")
capture(55,1/55)
click("AskAI")
assert(question.TextEditable==false and question.Text:find("60.0 sampled FPS",1,true))
click("SelectQuestion")
assert(question.SelectionStart==1 and question.CursorPosition==#question.Text+1)
assert(requests==0 and not send.Visible)
access.Text=token
click("ConnectAI")
assert(requests==0 and access.Text=="")
local function pair()
	adverse=nil
	access.Text=fake
	click("ConnectAI")
	assert(access.Text=="")
	assert(send.Visible and connect.Text=="Disconnect")
end
pair()
assert(requests==1 and sent==0)
click("SendAI")
assert(answer.Text=="Safe response." and requests==2 and sent==1)
for _,cause in ipairs({"error","malformed","large","duplicate","disconnect","back","close","expire","retry"}) do
	if not send.Visible then pair() end
	local start=sent
	adverse=cause
	click("SendAI")
	assert(sent==start+1)
	assert(not status.Text:find(token,1,true))
	if cause=="duplicate" then assert(answer.Text=="Safe response.")
	else assert(answer.Text=="") end
	if cause=="back" then click("AskAI") end
	if cause=="close" then
		panel.Enabled=true enabledChanged:fire()
		click("AskAI")
		assert(not send.Visible)
	end
end
assert(writeCount==1)
print("passed advice lifecycle",requests,sent)
for _, provider in ipairs({"Claude", "Ollama", "MCP"}) do
	selectedProvider = provider
	pair()
	assert(send.Text == (provider == "MCP" and "Share question" or "Send question"))
	click("SendAI")
	assert(answer.Text == "Safe response.")
	click("ConnectAI")
end
assert(not send.Visible and writeCount == 1)
