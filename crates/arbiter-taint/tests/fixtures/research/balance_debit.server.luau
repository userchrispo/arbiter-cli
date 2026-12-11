local Spend = game:GetService("ReplicatedStorage"):WaitForChild("Spend")
Spend.OnServerEvent:Connect(function(player, cost)
	if typeof(cost) ~= "number" or cost ~= cost or cost < 0 then return end
	local ls = player.leaderstats
	if ls.Coins.Value < cost then return end
	ls.Coins.Value -= cost
end)
