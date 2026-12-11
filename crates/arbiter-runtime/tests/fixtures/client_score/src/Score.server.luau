local Players = game:GetService("Players")
local Remotes = game:GetService("ReplicatedStorage"):WaitForChild("Remotes")

Players.PlayerAdded:Connect(function(player)
	local stats = Instance.new("Folder")
	stats.Name = "leaderstats"
	stats.Parent = player
	local coins = Instance.new("IntValue")
	coins.Name = "Coins"
	coins.Value = 100
	coins.Parent = stats
	local swords = Instance.new("IntValue")
	swords.Name = "Swords"
	swords.Value = 1
	swords.Parent = stats
end)

local function stat(player, name)
	local ls = player:FindFirstChild("leaderstats")
	return ls and ls:FindFirstChild(name)
end

-- Bug: the client reports its own score and the server pays it.
Remotes.SubmitScore.OnServerEvent:Connect(function(player, score)
	if typeof(score) ~= "number" or score ~= score or score < 0 or score > 1000 then
		return
	end
	stat(player, "Coins").Value += math.floor(score)
end)
