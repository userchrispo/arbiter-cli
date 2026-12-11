local Roll = game:GetService("ReplicatedStorage"):WaitForChild("Roll")
Roll.OnServerEvent:Connect(function(player, sides)
	if typeof(sides) ~= "number" or sides ~= sides or sides < 1 or sides > 20 then return end
	local r = math.random(1, sides)
	player.leaderstats.Coins.Value += r
end)
