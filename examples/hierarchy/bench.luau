-- Synthetic Luau benchmark, independent of Studio and any game.
local fixture = require("./Fixture")
local baselineOnly = ... == "baseline"
local observe = if baselineOnly then nil else require("./BasePartCounter")
local size = 8192
local runs = 31

-- Scene setup and reference checks stay outside the timed interval. Include
-- the initial scan, connections, changes, all reads and disconnection.
local function measure(steps, replacements, indexed)
    local live = table.create(size)
    local spare = table.create(size)
    for i = 1, size do
        live[i] = fixture.object(i % 4 ~= 0)
        spare[i] = fixture.object(i % 4 == 0)
    end
    local root = fixture.scene(live)
    local values = table.create(steps)
    local cursor = 1

    local start = os.clock()
    local counter = if indexed then observe(root, size) else nil
    for step = 1, steps do
        for _ = 1, replacements do
            spare[cursor] = root:swap(cursor, spare[cursor])
            cursor = cursor % size + 1
        end
        values[step] = if indexed then counter.read() else fixture.recount(root)
    end
    if counter then
        counter.stop()
    end
    local elapsed = (os.clock() - start) * 1000

    assert(root.snapshots == (if indexed then 1 else steps))
    assert(values[steps] == fixture.recount(root))
    return values, elapsed
end

local function summarize(label, samples)
    table.sort(samples)
    local mean, variance = 0, 0
    for _, v in samples do
        mean += v / runs
    end
    for _, v in samples do
        variance += (v - mean) ^ 2 / runs
    end
    local median = samples[math.ceil(runs / 2)]
    print(string.format("%s median %.3f ms, SD %.3f ms, p95 %.3f ms, p99 %.3f ms",
        label, median, math.sqrt(variance), samples[math.ceil(runs * 0.95)], samples[math.ceil(runs * 0.99)]))
    return median
end

local function compare(steps, replacements)
    print(string.format("Synthetic %d descendants, reads %d, replacements/read %d, trials %d", size, steps, replacements, runs))
    local scans, updates = {}, {}
    for i = 0, runs do
        local before, after, scanTime, updateTime
        if i % 2 == 0 and not baselineOnly then
            after, updateTime = measure(steps, replacements, true)
        end
        before, scanTime = measure(steps, replacements, false)
        if i % 2 == 1 and not baselineOnly then
            after, updateTime = measure(steps, replacements, true)
        end
        if not baselineOnly then
            for step = 1, steps do
                assert(after[step] == before[step], "count mismatch at step " .. step)
            end
        end
        if i > 0 then
            scans[i], updates[i] = scanTime, updateTime
        end
    end
    local before = summarize("recount", scans)
    if not baselineOnly then
        local after = summarize("index", updates)
        print(string.format("recount/index %.2fx", before / after))
    end
end

compare(1, 0)
compare(240, 4)
compare(24, size)
