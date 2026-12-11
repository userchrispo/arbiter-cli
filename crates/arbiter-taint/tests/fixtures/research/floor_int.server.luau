local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
	if typeof(qty) ~= "number" or qty ~= qty or math.floor(qty) ~= qty or qty < 1 then return end
	local ls = player.leaderstats
	ls.Gems.Value += qty
end)
