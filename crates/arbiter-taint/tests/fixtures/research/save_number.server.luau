local Remote = game:GetService("ReplicatedStorage"):WaitForChild("SetVolume")
local profiles = {}

Remote.OnServerEvent:Connect(function(player, volume)
	if typeof(volume) ~= "number" then
		return
	end
	local profile = profiles[player]
	if profile then
		profile.Data.Volume = volume
	end
end)
