local PlayerService = require(script.Parent.PlayerService)
local YardService = {}

function YardService.sell(player, uid)
    local car = Yard.take(player, uid)
    if not car then return end
    PlayerService.addCash(player, car.value)
    Effects.playAt(World.anchor("Yard", "SellCounter"))
end

-- The same kind of action done right: the server checks the player is at the counter.
function YardService.claimTip(player)
    local counter = World.anchor("Yard", "TipCounter")
    if player:DistanceFromCharacter(counter.Position) > 12 then return end
    PlayerService.addCash(player, 5)
end

function YardService.init()
    PlayerService.onIntent("SellCar", YardService.sell)
    PlayerService.onIntent("ClaimTip", YardService.claimTip)
end

return YardService
