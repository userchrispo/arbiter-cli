local prompt = workspace:WaitForChild("Chest"):WaitForChild("ProximityPrompt")
prompt.Triggered:Connect(function(player)
	player.leaderstats.Coins.Value += 25
end)
