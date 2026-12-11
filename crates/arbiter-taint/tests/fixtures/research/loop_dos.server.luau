local Spawn = game:GetService("ReplicatedStorage"):WaitForChild("SpawnPets")
Spawn.OnServerEvent:Connect(function(player, count)
	if typeof(count) ~= "number" or count ~= count or count < 1 then return end
	for i = 1, count do
		local pet = Instance.new("Part")
		pet.Name = "Pet" .. i
		pet.Parent = workspace
	end
end)
