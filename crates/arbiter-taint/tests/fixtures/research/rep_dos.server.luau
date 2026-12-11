local Shout = game:GetService("ReplicatedStorage"):WaitForChild("Shout")
Shout.OnServerEvent:Connect(function(player, word, times)
	if typeof(word) ~= "string" or typeof(times) ~= "number" then return end
	local msg = string.rep(word, times)
	print(msg)
end)
