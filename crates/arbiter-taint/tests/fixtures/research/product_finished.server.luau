local MPS = game:GetService("MarketplaceService")
local Players = game:GetService("Players")
local GEM_PACK = 123456

local function onFinished(userId, productId, isPurchased)
	local p = Players:GetPlayerByUserId(userId)
	if p and isPurchased and productId == GEM_PACK then
		p.leaderstats.Gems.Value += 500
	end
end

MPS.PromptProductPurchaseFinished:Connect(onFinished)
