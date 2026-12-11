local Remote = game:GetService("ReplicatedStorage"):WaitForChild("SaveOutfit")
local profiles = {}

Remote.OnServerEvent:Connect(function(player, name)
	if typeof(name) ~= "string" or not utf8.len(name) or #name > 20 then
		return
	end
	local profile = profiles[player]
	if profile then
		profile.Data.Outfits[name] = true
	end
end)
