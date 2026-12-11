local Players = game:GetService("Players")
for _, coin in workspace:WaitForChild("Coins"):GetChildren() do
	coin.Touched:Connect(function(hit)
		local player = Players:GetPlayerFromCharacter(hit.Parent)
		local root = player and player.Character and player.Character:FindFirstChild("HumanoidRootPart")
		if not root or (root.Position - coin.Position).Magnitude > 8 then return end
		player.leaderstats.Coins.Value += 1
		coin:Destroy()
	end)
end
