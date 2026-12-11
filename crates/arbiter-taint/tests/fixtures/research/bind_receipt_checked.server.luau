local MPS = game:GetService("MarketplaceService")
local Players = game:GetService("Players")
local DataStoreService = game:GetService("DataStoreService")
local Purchases = DataStoreService:GetDataStore("Purchases")
MPS:BindReceiptHandler(Enum.ReceiptType.DeveloperProduct, function(receipt)
	local p = Players:GetPlayerByUserId(receipt.PlayerId)
	if not p then
		return Enum.ReceiptDecision.NotProcessedYet
	end
	local ok, fresh = pcall(function()
		return Purchases:UpdateAsync(receipt.PurchaseId, function(seen)
			if seen then
				return nil
			end
			return true
		end)
	end)
	if not ok then
		return Enum.ReceiptDecision.NotProcessedYet
	end
	if fresh then
		p.leaderstats.Gems.Value += 100
	end
	return Enum.ReceiptDecision.Processed
end)
