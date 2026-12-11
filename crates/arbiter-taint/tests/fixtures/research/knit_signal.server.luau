local Knit = require(game:GetService("ReplicatedStorage").Packages.Knit)

local TipService = Knit.CreateService({
	Name = "TipService",
	Client = {
		Tip = Knit.CreateSignal(),
	},
})

function TipService:KnitStart()
	self.Client.Tip:Connect(function(player, amount)
		if typeof(amount) ~= "number" or amount ~= amount then
			return
		end
		player.leaderstats.Coins.Value -= amount
	end)
end

return TipService
