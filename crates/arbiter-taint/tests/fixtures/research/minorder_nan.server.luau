local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
	if typeof(qty) ~= "number" then return end
	qty = math.floor(math.max(math.min(qty, 99), 1))
	player.leaderstats.Gems.Value += qty
end)
