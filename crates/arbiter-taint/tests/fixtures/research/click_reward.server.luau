local button = workspace:WaitForChild("FreeCashButton")
button.ClickDetector.MouseClick:Connect(function(player)
	-- MaxActivationDistance = 10 in Studio, but the server never checks it.
	player.leaderstats.Cash.Value += 100
end)
