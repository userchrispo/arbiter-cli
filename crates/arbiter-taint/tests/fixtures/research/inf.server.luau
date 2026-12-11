local Gift = game:GetService("ReplicatedStorage"):WaitForChild("Gift")
Gift.OnServerEvent:Connect(function(player, amount)
	if typeof(amount) ~= "number" or amount ~= amount or amount < 1 then return end
	player.leaderstats.Gems.Value += amount
end)
