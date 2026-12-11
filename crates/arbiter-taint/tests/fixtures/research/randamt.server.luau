local Roll = game:GetService("ReplicatedStorage"):WaitForChild("Roll")
Roll.OnServerEvent:Connect(function(player, maxWin)
	local r = math.random(1, maxWin)
	player.leaderstats.Coins.Value += r
end)
