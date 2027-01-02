# Check one object without listing the whole world

When a script already holds an object and only asks whether it belongs to Workspace, a direct check can avoid building and searching a new array. Start with a script you own that already works. The [preview module](../studio-plugin/HierarchyMembership.luau) returns proposed source text. It has no Studio dependencies, permissions, file access or editing behavior.

## Example

A game tracks a list of candidate objects. Before using each one, it checks if the object is still in the world.

```luau
for _, item in ipairs(candidates) do
    if table.find(workspace:GetDescendants(), item) then
        showIndicator(item)
    end
end
```

The preview keeps the loop and its body intact. Only the middle line changes.

```luau
    if typeof(item) == "Instance" and item ~= workspace and item:IsDescendantOf(workspace) then
```

For a direct child check using `GetChildren()`, the replacement uses `typeof(item) == "Instance" and item.Parent == workspace`. A grandchild fails that check. Both variants return false for a detached object or a non-instance value.

Roblox documents that [GetChildren](https://create.roblox.com/docs/reference/engine/classes/Instance#GetChildren) returns an array of objects with that parent. [GetDescendants](https://create.roblox.com/docs/reference/engine/classes/Instance#GetDescendants) includes every lower level. [table.find](https://create.roblox.com/docs/reference/engine/libraries/table#find) searches linearly and returns an index or nil. The [type check](https://create.roblox.com/docs/reference/engine/globals/RobloxGlobals#typeof) guards the [ancestry query](https://create.roblox.com/docs/reference/engine/classes/Instance#IsDescendantOf). Neither direct check keeps a stale list across reparenting.

## What qualifies

Call `optimizer.find(source)` on the returned module. Success returns a plan with the one-based `line`, full `before` and `after` lines without line terminators, method name `kind` and full `replacement` preserving indentation, existing line endings and surrounding text. Failure returns `nil, reason`.

* The script has exactly one standalone `if table.find(workspace:GetDescendants(), item) then` or `GetChildren()` counterpart. The candidate must be a plain identifier declared directly above it. Blank lines and line comments can intervene.
* Accepted declarations include `local item = hit`, `local item = script.Parent`, `local item = hits[1]`, `local item = workspace:FindFirstChild("Pad")`, the example loop and `local function contains(item)`.
* Index consumers, optional start indices, additional conditions, calls or field accesses in the candidate argument, ambiguous globals, long strings or comments, and interpolated strings are skipped. Conservative checks also reject unrelated uses such as other table operations, type checks, and some valid Luau expressions.
* Limits are 128 KiB of UTF-8 source, 4,096 lines, 1,024 bytes per line, 128 nested blocks and delimiters, and a 48-byte candidate name.

## Safety and verification

Use a valid script with ordinary Roblox globals and access to the same object hierarchy through both APIs. Exclude [sandboxed contexts](https://create.roblox.com/docs/scripting/capabilities#instance-access-control), externally altered environments and restricted instances. A script may retain a reference it cannot discover by enumeration. Source alone cannot establish those permissions. The recognizer rejects suspicious syntax but cannot compile or validate the entire script inside Studio.

Review the exact diff in a private copy. Save the original, verify the editor still matches the preview, check Script Analysis and explicitly approve any edit. Test direct children, nested objects, removed objects and objects reparented during a playtest on the intended client or server. Compare the same scenario in Studio's [Script Profiler](https://create.roblox.com/docs/studio/optimization/scriptprofiler) before and after. Restore the original if outcomes differ. Rare checks and small hierarchies can have negligible impact.

## Reproduce the measurements

From the repository root with release builds of [Luau](https://github.com/luau-lang/luau) on PATH, run these commands. The optional emission step prints fixed before and after fixtures for the separate compiler.

```sh
luau -O2 tests/membership.luau
luau -O2 tests/membership.luau -a emit > membership-fixtures.luau
luau-compile -O2 --null membership-fixtures.luau
luau -O2 benches/membership.luau
```

For an optional native check, paste [the benchmark](../benches/membership.luau) into the Command Bar in a blank Studio place in **Edit** mode. It creates temporary Folders under unparented roots, yields between pairs and destroys its objects on completion or a caught error. It prints summary rows in Output. Avoid running other workloads during measurement. The native path has been tested only with a mock host here. Measure your actual experience separately.

### Standalone Luau results

Synthetic Lua tables and an interpreted breadth-first traversal model the hierarchy. The baseline gets the exact result capacity for free. An additional control gets the entire traversal for free and just clones the array and calls `table.find`. Native engine costs can differ substantially. These numbers describe **batches of mock calls**, with no inference about frame rate, animation quality or gameplay timing.

Linux x86-64, AMD EPYC 9V74, one pinned logical CPU, Luau `658989e` release build, `-O2`. Each batch mixes direct, nested, root, detached, external, non-instance and nil cases. Both paths warm up once. Each of 31 pairs alternates order, with garbage collection before each timed batch in the standalone CLI. Numbers are median milliseconds with sample standard deviation in parentheses. Each fixture checks every candidate individually and asserts a weighted checksum for each timed batch.

| Fixture | Checks per batch | Snapshot and search, ms (SD) | Direct, ms (SD) |
| --- | ---: | ---: | ---: |
| One child | 30,000 | 3.698 (0.638) | 1.844 (0.473) |
| One descendant | 30,000 | 5.649 (0.960) | 2.523 (0.356) |
| 256 direct children | 10,000 | 8.780 (1.216) | 0.584 (0.237) |
| 4,096 descendants, 256 branches, depth 16 | 500 | 174.294 (40.882) | 0.053 (0.018) |
| 4,096 descendants, clone-only control | 3,000 | 62.202 (21.270) | 0.331 (0.086) |
| Single chain, depth 128 | 5,000 | 45.926 (5.287) | 1.044 (0.172) |

An initial mock appended each branch with `table.move`. Repeated destination resizing exaggerated the baseline. Those measurements were discarded. The preallocated traversal above removes that artifact. Compare only within each row.
