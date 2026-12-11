local Remote = game:GetService("ReplicatedStorage"):WaitForChild("Favorite")
local profiles = {}

Remote.OnServerEvent:Connect(function(player, itemId)
	local profile = profiles[player]
	if profile then
		profile.Data.Favorites[itemId] = true
	end
end)
