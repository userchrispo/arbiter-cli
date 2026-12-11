local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
	if typeof(qty) ~= "number" or qty ~= qty or qty < 1 or qty > 99 or math.floor(qty) ~= qty then return end
	local ls = player.leaderstats
	if ls.Coins.Value < 10 * qty then return end
	ls.Coins.Value -= 10 * qty
	ls.Gems.Value += qty
end)
