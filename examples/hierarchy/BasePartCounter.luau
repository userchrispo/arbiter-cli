-- Opt-in diagnostic example for a live, developer-selected root.
-- Read only after ancestry signals have drained. Deferred reads can lag.
-- The root itself is excluded. No descendants or properties are modified.
local function observe(root: Instance, maxParts: number)
    assert(type(maxParts) == "number" and maxParts >= 1 and maxParts <= 65536
        and maxParts % 1 == 0, "maxParts must be an integer in 1..65536")

    local members = {}
    local count = 0
    local connections = {}
    local active = true

    local function stop()
        if not active then
            return
        end
        active = false
        for _, connection in connections do
            connection:Disconnect()
        end
        table.clear(connections)
        members = {}
        count = 0
    end

    local function add(item)
        if not active or members[item] or not item:IsA("BasePart") then
            return
        end
        if count == maxParts then
            -- Invalidate instead of exposing a truncated count.
            stop()
            return
        end
        members[item] = true
        count += 1
    end

    local function remove(item)
        -- DescendantRemoving can fire before Parent changes. Use the signal
        -- itself. Rechecking the tree here can give the previous result.
        if active and members[item] then
            members[item] = nil
            count -= 1
        end
    end

    local ok, reason = pcall(function()
        connections[1] = root.DescendantAdded:Connect(add)
        connections[2] = root.DescendantRemoving:Connect(remove)
        connections[3] = root.Destroying:Connect(stop)
        for _, item in root:GetDescendants() do
            add(item)
            if not active then
                break
            end
        end
    end)
    if not ok then
        stop()
        error(reason, 0)
    end

    return table.freeze({
        read = function()
            return if active then count else nil
        end,
        contains = function(item)
            return if active then members[item] == true else nil
        end,
        stop = stop,
    })
end

return observe
