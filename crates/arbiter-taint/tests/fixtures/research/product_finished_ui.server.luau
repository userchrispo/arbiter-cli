local MPS = game:GetService("MarketplaceService")
local Players = game:GetService("Players")
local pending = {}

MPS.PromptProductPurchaseFinished:Connect(function(userId, _productId, isPurchased)
	local p = Players:GetPlayerByUserId(userId)
	if p and not isPurchased then
		pending[p] = nil
	end
	print("prompt closed", userId)
end)
