local PlayerService = {}

function PlayerService.addCash(player, amount)
    player:SetAttribute("Cash", (player:GetAttribute("Cash") or 0) + amount)
end

return PlayerService
