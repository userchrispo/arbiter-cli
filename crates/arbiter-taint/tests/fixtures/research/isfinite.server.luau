local Gift = game:GetService("ReplicatedStorage"):WaitForChild("Gift")
Gift.OnServerEvent:Connect(function(player, amount)
	if typeof(amount) ~= "number" or not math.isfinite(amount) or amount < 1 then return end
	player.leaderstats.Gems.Value += amount
end)
