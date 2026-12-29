-- Standalone Luau CLI. Keep both variants statically compiled with standard
-- optimized built-ins. tests/tablework.luau checks the generated loop.
local function before(cards)
	local newest = {}
	for _, card in ipairs(cards) do
		table.insert(newest, 1, card)
	end
	return newest
end

local function after(cards)
	local newest = {}
	for _, card in ipairs(cards) do
		table.insert(newest, card)
	end
	for lo = 1, #newest / 2 do
		local hi = #newest + 1 - lo
		newest[lo], newest[hi] = newest[hi], newest[lo]
	end
	return newest
end

-- Rebuild an inventory in newest-first order, then read up to eight visible
-- cards. This measures Luau work only. No engine, asset or UI cost modeled.
local function batch(build, cards, count)
	local sum = 0
	local start = os.clock()
	for _ = 1, count do
		local newest = build(cards)
		sum += #newest
		for j = 1, math.min(8, #newest) do
			sum += newest[j].id * j
		end
	end
	return (os.clock() - start) * 1000, sum
end

local function stats(times)
	table.sort(times)
	local mean, sum = 0, 0
	for _, v in ipairs(times) do mean += v / #times end
	for _, v in ipairs(times) do sum += (v - mean)^2 end
	return times[math.ceil(#times / 2)], math.sqrt(sum / (#times - 1))
end

local function run(size, count)
	local cards = table.create(size)
	for i = 1, size do cards[i] = {id = i, name = "Pet " .. i} end
	local a, b = before(cards), after(cards)
	assert(#a == size and #b == size)
	for i = 1, size do
		assert(rawequal(a[i], cards[size + 1 - i]) and rawequal(a[i], b[i]))
	end
	local _, expected = batch(before, cards, count)
	local _, check = batch(after, cards, count)
	assert(expected == check)
	local function timed(build, readings)
		collectgarbage("collect")
		local ms, checksum = batch(build, cards, count)
		assert(checksum == expected)
		table.insert(readings, ms)
	end
	local left, right = {}, {}
	for i = 1, 31 do
		if i % 2 == 1 then
			timed(before, left)
			timed(after, right)
		else
			timed(after, right)
			timed(before, left)
		end
		print(string.format("pair,%d,%d,%d,%.9f,%.9f,%d", size, count, i, left[i], right[i], expected))
	end
	local am, asd = stats(left)
	local bm, bsd = stats(right)
	print(string.format("summary,%d,%d,%.6f,%.6f,%.6f,%.6f,%.2f", size, count, am, asd, bm, bsd, am / bm))
end

print("pair,cards,rebuilds,sample,baseline_ms,changed_ms,checksum")
print("summary,cards,rebuilds,baseline_median_ms,baseline_sd_ms,changed_median_ms,changed_sd_ms,speedup")
run(8, 2048)
run(64, 256)
run(256, 64)
run(1024, 16)
run(4096, 4)
run(16384, 1)
