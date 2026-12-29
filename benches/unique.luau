-- Standalone Luau. Compare fully compiled constructors on identical synthetic
-- item lists. First occurrence wins. Include eight visible items per rebuild.
local function before(items)
	local out = {}
	for _, item in ipairs(items) do
		if not table.find(out, item) then
			table.insert(out, item)
		end
	end
	return out
end
local function after(items)
	local out = {}
	do
		local __src = items
		local __seen = getmetatable(__src) == nil and type(__src) == "table" and rawlen(__src) >= 128 and {} or nil
		for _, item in ipairs(__src) do
			if __seen and (type(item) == "string" or (type(item) == "number" and item == item)) then
				if __seen[item] then continue end
				__seen[item] = true
			elseif table.find(out, item) then continue end
			table.insert(out, item)
		end
	end
	return out
end

local function batch(build, items, repeats)
	local sum = 0
	local start = os.clock()
	for _ = 1, repeats do
		local unique = build(items)
		sum += #unique
		for i = 1, math.min(8, #unique) do
			sum += #tostring(unique[i]) * i
		end
	end
	return 1000 * (os.clock() - start), sum
end
local function summarize(samples)
	table.sort(samples)
	local mean, ss = 0, 0
	for _, v in ipairs(samples) do mean += v / #samples end
	for _, v in ipairs(samples) do ss += (v - mean)^2 end
	return samples[math.ceil(#samples / 2)], math.sqrt(ss / #samples)
end
local function compare(n, distinct, repeats, ids)
	local items = table.create(n)
	for i = 1, n do
		local id = (i - 1) % distinct + 1
		items[i] = ids and id or ("Badge_" .. id)
	end
	local original, changed = before(items), after(items)
	assert(#original == distinct and #changed == #original)
	for i = 1, distinct do assert(original[i] == changed[i] and changed[i] == items[i]) end
	local _, control = batch(before, items, repeats)
	local _, warmup = batch(after, items, repeats)
	assert(control == warmup)
	local label = (ids and "IDs" or "names") .. "," .. n .. "," .. distinct .. "," .. repeats
	local function measure(f)
		collectgarbage("collect")
		local ms, sum = batch(f, items, repeats)
		assert(sum == control)
		return ms
	end
	local a, b = {}, {}
	for i = 1, 31 do
		if i % 2 == 1 then
			a[i], b[i] = measure(before), measure(after)
		else
			b[i], a[i] = measure(after), measure(before)
		end
		print(string.format("pair,%s,%d,%.9f,%.9f,%d", label, i, a[i], b[i], control))
	end
	local left, lsd = summarize(a)
	local right, rsd = summarize(b)
	print(string.format("summary,%s,%.6f,%.6f,%.6f,%.6f,%.2f", label, left, lsd, right, rsd, left/right))
end

print("pair,kind,n,distinct,repeats,sample,before_ms,after_ms,checksum")
print("summary,kind,n,distinct,repeats,before_ms,pop_sd_ms,after_ms,pop_sd_ms,ratio")
compare(8, 8, 2048)
compare(128, 128, 128)
compare(4096, 4, 4)
compare(4096, 1024, 4)
compare(4096, 4096, 4)
compare(4096, 4096, 4, true)
compare(16384, 16384, 1)
