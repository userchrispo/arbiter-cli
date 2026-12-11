local MPS = game:GetService("MarketplaceService")
local Players = game:GetService("Players")
MPS:BindReceiptHandler(function(receipt)
	local p = Players:GetPlayerByUserId(receipt.PlayerId)
	if p then p.leaderstats.Gems.Value += 100 end
	return Enum.ProductPurchaseDecision.PurchaseGranted
end)
