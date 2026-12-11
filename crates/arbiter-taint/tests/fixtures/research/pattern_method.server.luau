local Filter = game:GetService("ReplicatedStorage"):WaitForChild("Filter")
Filter.OnServerEvent:Connect(function(player, word)
	if typeof(word) ~= "string" then return end
	local bio = player:GetAttribute("Bio") or ""
	player:SetAttribute("Bio", bio:gsub(word, "***"))
end)
