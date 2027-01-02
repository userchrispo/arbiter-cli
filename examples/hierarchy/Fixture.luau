-- Synthetic Luau test double. No engine calls or Roblox timing model.
local function signal()
    local handlers = {}
    local function connect(_, callback)
        handlers[callback] = true
        return {
            Disconnect = function()
                handlers[callback] = nil
            end,
        }
    end

    return {
        Connect = connect,
        fire = function(_, object)
            for handler in handlers do
                handler(object)
            end
        end,
        handlers = handlers,
    }
end

local function isA(self, class)
    return class == "BasePart" and self.part
end

local function object(part)
    return { Name = "ReusedName", IsA = isA, part = part }
end

local function scene(items)
    return {
        items = items,
        snapshots = 0,
        DescendantAdded = signal(),
        DescendantRemoving = signal(),
        Destroying = signal(),
        GetDescendants = function(self)
            self.snapshots += 1
            return table.clone(self.items)
        end,
        swap = function(self, index, incoming)
            local old = self.items[index]
            self.DescendantRemoving:fire(old)
            self.items[index] = incoming
            self.DescendantAdded:fire(incoming)
            return old
        end,
    }
end

local function recount(root)
    local count = 0
    for _, item in root:GetDescendants() do
        if item:IsA("BasePart") then
            count += 1
        end
    end
    return count
end

return { scene = scene, object = object, recount = recount }
