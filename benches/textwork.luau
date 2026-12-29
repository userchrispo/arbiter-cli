-- Synthetic CPU workload. Run with luau -O2 benches/textwork.luau.
-- The two functions are static so the CLI's selected optimization level applies.
local function original(items)
	local label = ""
	for _, item in ipairs(items) do
		label ..= tostring(item.Name) .. "\n"
	end
	return label
end

local function edited(items)
	local label = ""
	do
		local __textParts = {}
		for _, item in ipairs(items) do
			__textParts[#__textParts + 1] = tostring(item.Name) .. "\n"
		end
		label = table.concat(__textParts)
	end
	return label
end

local function timing(fn, items, repeats, expected)
	collectgarbage("collect")
	local bytes, last = 0, ""
	local start = os.clock()
	for _ = 1, repeats do
		last = fn(items)
		bytes += #last
	end
	local ms = (os.clock() - start) * 1000
	assert(bytes == #expected * repeats and last == expected)
	return ms
end

local function summary(samples)
	table.sort(samples)
	local mean = 0
	for _, value in ipairs(samples) do mean += value / #samples end
	local squares = 0
	for _, value in ipairs(samples) do squares += (value - mean)^2 end
	return samples[16], math.sqrt(squares / #samples)
end

local raw = ... == "raw"
for _, n in ipairs({0, 4, 32, 128, 512, 1024, 4096}) do
	local rows = {}
	for i = 1, n do
		rows[i] = {Name = string.format("Inventory slot %04d - test item", i)}
	end
	local repeats = math.floor(4096 / math.max(1, n))
	local expected = original(rows)
	assert(edited(rows) == expected)
	local a, b = {}, {}
	for pair = 1, 31 do
		if pair % 2 == 1 then
			a[pair] = timing(original, rows, repeats, expected)
			b[pair] = timing(edited, rows, repeats, expected)
		else
			b[pair] = timing(edited, rows, repeats, expected)
			a[pair] = timing(original, rows, repeats, expected)
		end
		if raw then print(string.format("pair,%d,%d,%d,%.9f,%.9f,%d", n, repeats, pair, a[pair], b[pair], #expected)) end
	end
	local before, sd1 = summary(a)
	local after, sd2 = summary(b)
	print(string.format("summary,%d,%d,%.6f,%.6f,%.6f,%.6f,%.2f,%d", n, repeats, before, sd1, after, sd2, before / after, #expected))
end
