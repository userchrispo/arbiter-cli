local Remote = game:GetService("ReplicatedStorage"):WaitForChild("SaveSettings")
local profiles = {}

Remote.OnServerEvent:Connect(function(player, volume, music, slot)
	if typeof(volume) ~= "number" or volume ~= volume or volume < 0 or volume > 1 then
		return
	end
	if typeof(music) ~= "boolean" then
		return
	end
	if typeof(slot) ~= "string" or not utf8.len(slot) or #slot > 20 then
		return
	end
	local profile = profiles[player]
	if profile then
		profile.Data.Volume = volume
		profile.Data.Music = music
		profile.Data.Slots[slot] = true
	end
end)
