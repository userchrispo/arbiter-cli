local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
	if typeof(qty) ~= "number" then return end
	qty = math.floor(math.max(1, math.min(qty, 99)))
	player.leaderstats.Gems.Value += qty
end)
