local Remote = game:GetService("ReplicatedStorage"):WaitForChild("SaveSettings")
local profiles = {}

Remote.OnServerEvent:Connect(function(player, settings)
	local profile = profiles[player]
	if profile then
		profile.Data.Settings = settings
	end
end)
