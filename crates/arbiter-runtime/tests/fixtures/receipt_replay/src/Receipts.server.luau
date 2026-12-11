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

local MarketplaceService = game:GetService("MarketplaceService")
local GEM_PACK = 1234567
-- Bug: no record of PurchaseId, so a receipt Roblox delivers again grants again.
MarketplaceService.ProcessReceipt = function(info)
	local player = Players:GetPlayerByUserId(info.PlayerId)
	if not player then
		return Enum.ProductPurchaseDecision.NotProcessedYet
	end
	if info.ProductId == GEM_PACK then
		stat(player, "Coins").Value += 500
	end
	return Enum.ProductPurchaseDecision.PurchaseGranted
end

Remotes.Buy.OnServerEvent:Connect(function(player)
	MarketplaceService:PromptProductPurchase(player, GEM_PACK)
end)
