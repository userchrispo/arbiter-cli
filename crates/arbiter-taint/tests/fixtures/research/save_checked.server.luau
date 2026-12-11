local Remote = game:GetService("ReplicatedStorage"):WaitForChild("SaveSettings")
local profiles = {}
local SLOT_NAMES = { A = true, B = true, C = true }

Remote.OnServerEvent:Connect(function(player, volume, music, slot)
	if typeof(volume) ~= "number" or volume ~= volume or volume < 0 or volume > 1 then
		return
	end
	if typeof(music) ~= "boolean" then
		return
	end
	if not SLOT_NAMES[slot] then
		return
	end
	local profile = profiles[player]
	if profile then
		profile.Data.Volume = volume
		profile.Data.Music = music
		profile.Data.Slots[slot] = true
	end
end)
