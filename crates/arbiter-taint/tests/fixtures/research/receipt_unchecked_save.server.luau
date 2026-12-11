local MPS = game:GetService("MarketplaceService")
local Players = game:GetService("Players")
local DataStoreService = game:GetService("DataStoreService")
local Purchases = DataStoreService:GetDataStore("Purchases")

local function processReceipt(receipt)
	local player = Players:GetPlayerByUserId(receipt.PlayerId)
	if not player then
		return Enum.ProductPurchaseDecision.NotProcessedYet
	end
	player.leaderstats.Gems.Value += 100
	pcall(function()
		Purchases:SetAsync(tostring(receipt.PurchaseId), true)
	end)
	return Enum.ProductPurchaseDecision.PurchaseGranted
end

MPS.ProcessReceipt = processReceipt
