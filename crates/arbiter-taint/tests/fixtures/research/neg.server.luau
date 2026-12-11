local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
	if typeof(qty) ~= "number" or qty ~= qty then return end
	local ls = player.leaderstats
	ls.Coins.Value -= 10 * qty
	ls.Gems.Value += qty
end)
