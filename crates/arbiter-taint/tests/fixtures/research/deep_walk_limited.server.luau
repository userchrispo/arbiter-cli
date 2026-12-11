local Remote = game:GetService("ReplicatedStorage"):WaitForChild("SaveBuild")
local builds = {}
local MAX_DEPTH = 4

local function copy(value, depth)
	if type(value) ~= "table" then
		return value
	end
	if depth > MAX_DEPTH then
		return nil
	end
	local out = {}
	for k, v in value do
		out[k] = copy(v, depth + 1)
	end
	return out
end

Remote.OnServerEvent:Connect(function(player, build)
	builds[player] = copy(build, 1)
end)
