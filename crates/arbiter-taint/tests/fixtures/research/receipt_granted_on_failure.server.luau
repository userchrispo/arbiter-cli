local MPS = game:GetService("MarketplaceService")
local Players = game:GetService("Players")
local DataStoreService = game:GetService("DataStoreService")
local Purchases = DataStoreService:GetDataStore("Purchases")

MPS.ProcessReceipt = function(receipt)
	local player = Players:GetPlayerByUserId(receipt.PlayerId)
	if not player then
		return Enum.ProductPurchaseDecision.NotProcessedYet
	end
	local ok = pcall(function()
		Purchases:SetAsync(tostring(receipt.PurchaseId), true)
	end)
	player.leaderstats.Gems.Value += 100
	if not ok then
		warn("save failed")
		return Enum.ProductPurchaseDecision.PurchaseGranted
	end
	return Enum.ProductPurchaseDecision.PurchaseGranted
end
