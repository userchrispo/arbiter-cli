local RS = game:GetService("ReplicatedStorage")
local Buy = RS:WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
	local ls = player.leaderstats
	ls.Coins.Value -= 10 * qty
	ls.Gems.Value += qty
end)
