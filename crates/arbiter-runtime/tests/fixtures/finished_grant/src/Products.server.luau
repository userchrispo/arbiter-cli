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
local COIN_PACK = 7654321
-- Bug: the product is granted from PromptProductPurchaseFinished instead of
-- ProcessReceipt, so it is granted without a receipt.
MarketplaceService.PromptProductPurchaseFinished:Connect(function(userId, productId, purchased)
	local player = Players:GetPlayerByUserId(userId)
	if player and purchased and productId == COIN_PACK then
		stat(player, "Coins").Value += 1000
	end
end)
MarketplaceService.ProcessReceipt = function()
	return Enum.ProductPurchaseDecision.PurchaseGranted
end

Remotes.Buy.OnServerEvent:Connect(function(player)
	MarketplaceService:PromptProductPurchase(player, COIN_PACK)
end)
