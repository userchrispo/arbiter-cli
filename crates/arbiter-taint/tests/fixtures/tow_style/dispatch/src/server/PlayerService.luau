local PlayerService = {}
local intentHandlers = {}
local Allowed = { "CommitTiming", "GrabResult", "SellCar", "ClaimTip" }

function PlayerService.onIntent(action, fn)
    intentHandlers[action] = fn
end

function PlayerService.addCash(player, amount)
    player:SetAttribute("Cash", (player:GetAttribute("Cash") or 0) + amount)
end

function PlayerService.init()
    local intent = game:GetService("ReplicatedStorage"):WaitForChild("Intent")
    intent.OnServerEvent:Connect(function(player, action, payload)
        if type(action) ~= "string" or not table.find(Allowed, action) then return end
        local fn = intentHandlers[action]
        if fn then fn(player, payload) end
    end)
end

return PlayerService
