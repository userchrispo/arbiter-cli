local Search = game:GetService("ReplicatedStorage"):WaitForChild("Search")
local Items = {"Legendary Sword of Fire (Epic Edition) #12345", "Shield"}
Search.OnServerInvoke = function(player, query)
	if typeof(query) ~= "string" or #query > 50 then return {} end
	local out = {}
	for _, name in Items do
		if string.find(name, query, 1, true) then table.insert(out, name) end
	end
	return out
end
