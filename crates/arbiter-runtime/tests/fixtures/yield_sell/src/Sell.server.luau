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

-- Bug: the check and the change are split by a yield (the price lookup), so two
-- sells sent together both pass the check and both pay out for one sword.
local MarketPrice = game:GetService("DataStoreService"):GetDataStore("Market")
Remotes.Sell.OnServerEvent:Connect(function(player)
	local swords = stat(player, "Swords")
	if swords.Value < 1 then
		return
	end
	local price = MarketPrice:GetAsync("sword") or 50
	stat(player, "Coins").Value += price
	swords.Value -= 1
end)
