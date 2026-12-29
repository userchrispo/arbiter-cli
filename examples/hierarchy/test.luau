-- Run with the standalone Luau CLI.
local fixture = require("./Fixture")
local observe = require("./BasePartCounter")

local function disconnected(root)
    assert(next(root.DescendantAdded.handlers) == nil)
    assert(next(root.DescendantRemoving.handlers) == nil)
    assert(next(root.Destroying.handlers) == nil)
end

local a, b, c = fixture.object(true), fixture.object(true), fixture.object(true)
local folder = fixture.object(false)
local scene = fixture.scene({ a, b, folder })
local counter = observe(scene, 3)
assert(counter.read() == 2 and counter.contains(a) and counter.contains(b))
assert(not counter.contains(folder) and not counter.contains(c))

-- Same name and class, distinct identity. Membership has no ordering contract.
scene:swap(1, c)
assert(counter.read() == 2 and not counter.contains(a) and counter.contains(c))
scene.items[1], scene.items[2] = scene.items[2], scene.items[1]
assert(counter.read() == fixture.recount(scene))
assert(counter.contains(c) and counter.contains(b))

-- Model a stream-out and stream-in of the same object. Duplicate notifications
-- for the initial snapshot or a removed object must be idempotent.
for _ = 1, 128 do
    scene.DescendantRemoving:fire(c)
    table.remove(scene.items, 2)
    scene.DescendantRemoving:fire(c)
    assert(counter.read() == 1 and not counter.contains(c))
    table.insert(scene.items, 2, c)
    scene.DescendantAdded:fire(c)
    scene.DescendantAdded:fire(c)
    assert(counter.read() == 2 and counter.contains(c))
end

-- A deferred removal and replacement can leave stale data until delivery.
-- Deliberately assert the limitation as well as agreement after the queue drains.
scene.items[2] = fixture.object(false)
assert(counter.read() ~= fixture.recount(scene))
scene.DescendantRemoving:fire(c)
scene.DescendantAdded:fire(scene.items[2])
assert(counter.read() == fixture.recount(scene))
assert(not counter.contains(c))

-- A saved callback should remain inert even after cleanup.
local pending = next(scene.DescendantAdded.handlers)
counter.stop()
counter.stop()
pending(a)
assert(counter.read() == nil and counter.contains(a) == nil)
disconnected(scene)

local second = observe(scene, 3)
assert(second.read() == 1)
scene.Destroying:fire()
disconnected(scene)
assert(second.read() == nil)

local large = fixture.scene({ a, b })
assert(observe(large, 1).read() == nil)
disconnected(large)
local full = observe(large, 2)
table.insert(large.items, c)
large.DescendantAdded:fire(c)
assert(full.read() == nil)
disconnected(large)
for _, limit in { 0, -1, 0.5, 65537, math.huge } do
    assert(not pcall(observe, large, limit))
    disconnected(large)
end

-- Mixed replacement batches, including returning identities and full churn.
local live, reserve = {}, {}
for i = 1, 127 do
    live[i] = fixture.object(i % 3 ~= 0)
    reserve[i] = fixture.object(i % 5 == 0)
end
local mixed = fixture.scene(live)
local index = observe(mixed, #live)
for step = 1, 200 do
    local changes = if step % 10 == 0 then #live else step % 13
    for j = 1, changes do
        local pos = (step * 3 + j * 7) % #live + 1
        reserve[pos] = mixed:swap(pos, reserve[pos])
    end
    assert(index.read() == fixture.recount(mixed))
    for pos, item in live do
        assert(index.contains(item) == item.part and not index.contains(reserve[pos]))
    end
end
index.stop()
disconnected(mixed)

local broken = fixture.scene({})
broken.GetDescendants = function() error("snapshot failed") end
assert(not pcall(observe, broken, 1))
disconnected(broken)
print("BasePartCounter synthetic checks passed")
