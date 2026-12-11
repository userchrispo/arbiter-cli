local Search = game:GetService("ReplicatedStorage"):WaitForChild("Search")
local Items = {"Legendary Sword of Fire (Epic Edition) #12345", "Shield"}
Search.OnServerInvoke = function(player, query)
	if typeof(query) ~= "string" or #query > 50 then return {} end
	local safe = query:gsub("%p", "%%%0")
	local out = {}
	for _, name in Items do
		if name:lower():match(safe:lower()) then table.insert(out, name) end
	end
	return out
end
