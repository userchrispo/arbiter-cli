local Shout = game:GetService("ReplicatedStorage"):WaitForChild("Shout")
Shout.OnServerEvent:Connect(function(player, word, times)
	if typeof(word) ~= "string" or #word > 20 then return end
	if typeof(times) ~= "number" or times ~= times or times < 1 or times > 10 then return end
	local msg = string.rep(word, times)
	print(msg)
end)
