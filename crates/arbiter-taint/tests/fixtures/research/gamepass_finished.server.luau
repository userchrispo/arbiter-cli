local MPS = game:GetService("MarketplaceService")
local VIP_PASS = 987654

MPS.PromptGamePassPurchaseFinished:Connect(function(player, passId, purchased)
	if purchased and passId == VIP_PASS then
		player:SetAttribute("Vip", true)
		player.leaderstats.Cash.Value += 10000
	end
end)
