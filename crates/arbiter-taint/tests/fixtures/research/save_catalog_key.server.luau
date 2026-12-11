local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Equip = ReplicatedStorage:WaitForChild("Equip")
local Favorite = ReplicatedStorage:WaitForChild("Favorite")
local Unfavorite = ReplicatedStorage:WaitForChild("Unfavorite")
local Catalog = { Sword = { price = 10 }, Shield = { price = 20 } }
local SLOTS = { "Head", "Body", "Feet" }
local profiles = {}

Equip.OnServerEvent:Connect(function(player, slot, itemName)
	if not table.find(SLOTS, slot) then
		return
	end
	local item = Catalog[itemName]
	if not item then
		return
	end
	local profile = profiles[player]
	if profile then
		profile.Data.Equipped[slot] = item.price
	end
end)

Favorite.OnServerEvent:Connect(function(player, itemName)
	if not Catalog[itemName] then
		return
	end
	local profile = profiles[player]
	if profile then
		profile.Data.Favorites[itemName] = true
	end
end)

Unfavorite.OnServerEvent:Connect(function(player, itemName)
	local profile = profiles[player]
	if profile then
		profile.Data.Favorites[itemName] = nil
	end
end)
