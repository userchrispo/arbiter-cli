local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
	if typeof(qty) ~= "number" then return end
	qty = math.clamp(qty, 1, 100)
	local ls = player.leaderstats
	if ls.Coins.Value < 10 * qty then return end
	ls.Coins.Value -= 10 * qty
	ls.Gems.Value += qty
end)
