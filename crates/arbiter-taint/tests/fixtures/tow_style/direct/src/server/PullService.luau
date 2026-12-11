local Remotes = game:GetService("ReplicatedStorage"):WaitForChild("Remotes")
local PlayerService = require(script.Parent.PlayerService)
local PullService = {}

local function bonusFor(timing)
    if timing == "perfect" then return 3 end
    if timing == "good" then return 2 end
    return 1
end

local function gradeTiming(c)
    local x = math.clamp(c, 0, 1)
    if math.abs(x - 0.5) < 0.05 then return "perfect" end
    if math.abs(x - 0.5) < 0.2 then return "good" end
    return "miss"
end

function PullService.commit(player, cursor01)
    if typeof(cursor01) ~= "number" or cursor01 ~= cursor01 then return end
    local timing = gradeTiming(cursor01)
    PlayerService.addCash(player, 25 * bonusFor(timing))
end

local function rollFor(player, entry, hits)
    local luck = 1 + hits / entry.maxHits
    return Drops.roll(entry.pool, luck)
end

function PullService.grabResult(player, payload)
    if type(payload) ~= "table" then return end
    local entry = Catalog[payload.id]
    if not entry then return end
    local hits = math.clamp(math.floor(tonumber(payload.hits) or 0), 0, entry.maxHits)
    if os.clock() - entry.startedAt < entry.minSeconds then
        hits = 0
    end
    rollFor(player, entry, hits)
end

function PullService.init()
    Remotes.CommitTiming.OnServerEvent:Connect(function(p, c)
        task.spawn(PullService.commit, p, c)
    end)
    Remotes.GrabResult.OnServerEvent:Connect(PullService.grabResult)
end

return PullService
