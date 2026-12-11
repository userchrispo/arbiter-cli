local MPS = game:GetService("MarketplaceService")
local VIP_PASS = 987654

MPS.PromptGamePassPurchaseFinished:Connect(function(player, passId, purchased)
	if not purchased or passId ~= VIP_PASS or player:GetAttribute("Vip") then
		return
	end
	local ok, owns = pcall(function()
		return MPS:UserOwnsGamePassAsync(player.UserId, VIP_PASS)
	end)
	if ok and owns then
		player:SetAttribute("Vip", true)
	end
end)
