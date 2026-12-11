local Remote = game:GetService("ReplicatedStorage"):WaitForChild("SaveBuild")
local builds = {}

local function copy(value)
	if type(value) ~= "table" then
		return value
	end
	local out = {}
	for k, v in value do
		out[k] = copy(v)
	end
	return out
end

Remote.OnServerEvent:Connect(function(player, build)
	builds[player] = copy(build)
end)
