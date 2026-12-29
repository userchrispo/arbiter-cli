# Check whether a group is empty without listing everything in it

An enemy wave, a player's inventory or a panel full of markers can contain many objects. If the script only needs to know whether an object is present, it can ask for the first one. The game still checks at the same times and runs the same action when the result is true.

## Example

A script checks whether there are any enemies left before starting the next wave.

```luau
local enemies = workspace:WaitForChild("Enemies")
if #enemies:GetChildren() == 0 then
    showNextWave()
end
```

The [preview rule](../studio-plugin/WorldWork.luau) suggests changing only the condition.

```luau
if enemies:FindFirstChildWhichIsA("Instance") == nil then
```

[GetChildren](https://create.roblox.com/docs/reference/engine/classes/Instance#GetChildren) returns an array of all direct children. [FindFirstChildWhichIsA](https://create.roblox.com/docs/reference/engine/classes/Instance#FindFirstChildWhichIsA) respects class inheritance. Every Roblox instance qualifies as an Instance, so the first matching child is enough. No match means nil. A [GetDescendants](https://create.roblox.com/docs/reference/engine/classes/Instance#GetDescendants) check keeps recursive scope by passing true. These searches return no array to the script. Roblox makes no guarantee about their internal running time.

## What the rule accepts

Call `rule.find(source)` on the returned Luau module. A successful preview contains the original line, proposed line, one-based line number, replacement source, kind `WorldEmpty`, title, reason in `why` and a check in `verify`. A skipped script returns nil and a reason. The module reads only the supplied text. It cannot run or apply the proposal.

* One simple if, elseif or while condition comparing the array length against zero or one. Empty checks use `== 0`, `<= 0` or `< 1`. Nonempty checks use `~= 0`, `> 0` or `>= 1`. A standalone if with `then return end` is also supported.
* A direct property path from workspace, game or script, or a supported top-level local bound to one of those paths or a simple WaitForChild, FindFirstChild or GetService call. The recognizer checks for ambiguous bindings across the file.
* The script must already work, use ordinary Roblox globals and have unrestricted access to the objects. Skip sandboxed scripts and restricted hierarchies. The module cannot check permissions, prove object types or validate an entire program. It rejects many valid scripts, including those with multiline tokens, interpolated strings, ambiguous references, unbalanced blocks or multiple matching conditions.
* The review accepts valid UTF-8 up to 128 KiB, 4,096 lines, 1,024 bytes per line and 128 nested blocks and delimiters. It preserves untouched bytes, indentation and line endings. Counts used for display, indexing or thresholds such as more than one item stay unchanged.

## Test a change

Use a saved private copy. In [Script Profiler](https://create.roblox.com/docs/studio/optimization/scriptprofiler), check whether time is spent calling the function often with a large group. Review the proposed line and Studio Script Analysis. Try an empty group, add the first object, add a nested object, move objects out and remove the last one. Confirm the same UI state, timing, triggers and animation. Include streaming and respawns if relevant. Repeat the identical playtest before and after and restore the original on any discrepancy. Skip a change that makes no measurable difference.

## Reproduce the measurements

From the checkout root with release [Luau](https://github.com/luau-lang/luau) tools on PATH, run the following commands.

```sh
luau-compile -O2 --null studio-plugin/WorldWork.luau tests/worldwork.luau benches/worldwork.luau
luau -O2 tests/worldwork.luau
luau -O2 benches/worldwork.luau
```

The [benchmark](../benches/worldwork.luau) also runs from Studio's Command Bar in a blank place in Edit mode. It creates temporary Folders beneath unparented roots, yields between pairs and destroys the folders when the test finishes or catches an error. The native path was rehearsed on a mock host only.

### Synthetic query batches

The standalone test uses Lua tables. The baseline receives a prebuilt array and only copies it, so traversal is free. The second path uses a mock first-match query with an explicit class check. A quarter of queries in each nonempty fixture use a separate empty group. Both paths warm up and check every timed checksum. Luau release 658989e at -O2, Linux x86-64, AMD EPYC 9V74, one pinned logical CPU. Each row reports median milliseconds per batch and population SD over 31 alternating pairs, collecting garbage before each timed batch.

| Group | Checks | Original ms (SD) | Proposed ms (SD) |
| --- | ---: | ---: | ---: |
| Empty | 20,000 | 1.824 (0.247) | 1.608 (0.216) |
| One child | 20,000 | 1.932 (0.507) | 2.244 (0.234) |
| 32 children | 20,000 | 2.619 (6.308) | 2.304 (1.782) |
| 256 children | 10,000 | 4.129 (0.877) | 1.036 (0.218) |
| 1,024 children | 4,000 | 5.563 (8.029) | 0.433 (0.350) |
| 4,096 descendants, depth 16 | 2,000 | 17.960 (11.974) | 0.210 (1.895) |

Host variance was high. A second 31-pair run measured 6.718 → 0.461 ms for 1,024 children and 20.681 → 0.221 ms for 4,096 descendants. The one-child result changed direction to 2.372 → 2.182 ms. No consistent small-group benefit is established. These tests compare algorithms in isolation. A frame-rate claim requires a real client and a repeatable game workload.
