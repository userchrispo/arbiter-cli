local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, raw)
	local qty = tonumber(raw)
	if not qty or qty < 1 then return end
	player.leaderstats.Gems.Value += qty
end)
