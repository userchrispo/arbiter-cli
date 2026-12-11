local Players = game:GetService("Players")
local Remotes = game:GetService("ReplicatedStorage"):WaitForChild("Remotes")

Players.PlayerAdded:Connect(function(player)
	local stats = Instance.new("Folder")
	stats.Name = "leaderstats"
	stats.Parent = player
	local coins = Instance.new("IntValue")
	coins.Name = "Coins"
	coins.Value = 100
	coins.Parent = stats
	local swords = Instance.new("IntValue")
	swords.Name = "Swords"
	swords.Value = 1
	swords.Parent = stats
end)

local function stat(player, name)
	local ls = player:FindFirstChild("leaderstats")
	return ls and ls:FindFirstChild(name)
end

-- Bug: qty is never checked. NaN passes "coins >= cost" (every NaN comparison is
-- false, so "coins < cost" is false too) and a negative qty pays the buyer.
local PRICE = 10
Remotes.Buy.OnServerEvent:Connect(function(player, qty)
	if typeof(qty) ~= "number" then
		return
	end
	local coins = stat(player, "Coins")
	local cost = PRICE * qty
	if coins.Value < cost then
		return
	end
	coins.Value -= cost
	stat(player, "Swords").Value += qty
end)
