local MPS = game:GetService("MarketplaceService")
local Players = game:GetService("Players")
local DataStoreService = game:GetService("DataStoreService")
local Purchases = DataStoreService:GetDataStore("Purchases")

MPS.ProcessReceipt = function(receipt)
	local player = Players:GetPlayerByUserId(receipt.PlayerId)
	if not player then
		return Enum.ProductPurchaseDecision.NotProcessedYet
	end
	local ok, err = pcall(function()
		Purchases:SetAsync(tostring(receipt.PurchaseId), true)
	end)
	if not ok then
		warn(err)
		return Enum.ProductPurchaseDecision.NotProcessedYet
	end
	player.leaderstats.Gems.Value += 100
	return Enum.ProductPurchaseDecision.PurchaseGranted
end
