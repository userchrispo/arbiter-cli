local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
	if local ls = player:FindFirstChild("leaderstats") then
		ls.Gems.Value += qty
	end
end)
