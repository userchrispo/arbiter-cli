local Sell = game:GetService("ReplicatedStorage"):WaitForChild("Sell")
Sell.OnServerEvent:Connect(function(player, item)
	if not item then return end
	local price = item.Price.Value
	player.leaderstats.Coins.Value += price
	item:Destroy()
end)
