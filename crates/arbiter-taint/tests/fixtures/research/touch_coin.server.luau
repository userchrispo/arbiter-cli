local Players = game:GetService("Players")
for _, coin in workspace:WaitForChild("Coins"):GetChildren() do
	coin.Touched:Connect(function(hit)
		local player = Players:GetPlayerFromCharacter(hit.Parent)
		if not player then return end
		player.leaderstats.Coins.Value += 1
		coin:Destroy()
	end)
end
