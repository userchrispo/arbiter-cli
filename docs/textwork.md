# Build long text once

An inventory menu can slow down when its script keeps copying every earlier row to add one more name. This [optional rule](../studio-plugin/TextWork.luau) proposes collecting each row and joining the text once. Small lists can run **slower**. Only try this on a long list or a frequent refresh that you have measured in [Script Profiler](https://create.roblox.com/docs/studio/optimization/scriptprofiler).

## What changes

```luau
local label = ""
for _, item in ipairs(items) do
    label ..= tostring(item.Name) .. "\n"
end
```

The proposed replacement keeps the same field reads, formatting, row order and trailing newline.

```luau
local label = ""
do
    local __textParts = {}
    for _, item in ipairs(items) do
        __textParts[#__textParts + 1] = tostring(item.Name) .. "\n"
    end
    label = table.concat(__textParts)
end
```

[Luau's concatenation implementation](https://github.com/luau-lang/luau/blob/658989e5a686c2983fc47bbf28c20a4733aef232/VM/src/lvmutils.cpp#L460-L519) copies the accumulated prefix again at each nonempty append. For equal-sized pieces, total copied text grows quadratically. [table.concat](https://github.com/luau-lang/luau/blob/658989e5a686c2983fc47bbf28c20a4733aef232/VM/src/ltablib.cpp#L321-L343) uses a string buffer. The edit retains the formatted pieces in a private table during the loop, then releases its local reference. It may use more peak memory.

## Review boundaries

`TextWork.find(source)` only returns a preview or `nil, reason`. A preview includes `kind = "TextJoin"`, one-based line, exact before/after blocks, full replacement, title, reason in `why` and test advice in `verify`. Surrounding text and consistent line endings are preserved. No game code is executed.

* The accepted block has four lines. The local must start empty. The loop uses `ipairs(items)` or `for i = 1, #items do` on a simple name. The sole append uses `..=` or `label = label ..`, with `tostring` or single-value `string.format`, an optional single field and an optional literal suffix. The numeric form reads `items[i]`. Raw operands are excluded because they could invoke a custom concatenation method.
* Comments within the block, ambiguous globals, name collisions, references to debug APIs, multiple matches, interpolation, multiline tokens and unsupported syntax are skipped. Conservative screening can also reject valid typed scripts. Limits include 128 KiB UTF-8, 4,096 lines, 1,024 bytes per line, 128 open blocks and delimiters, and 140 bytes per preview line.
* Use a valid script with standard Roblox globals, ordinary bounded lists and stable inputs. Exclude weak tables, altered environments, conversions depending on memory or source locations, and scripts near local or register limits. Source lines after the block move. The recognizer cannot verify a whole script or infer list size.
* Review the diff in a saved development copy, then explicitly approve it in a compatible host. Check Script Analysis and compare empty, sparse, short and longest lists for exact spacing, order, layout and line breaks. Replay the same menu action with matching graphics settings. Check CPU, memory, frame rate, controls and animation. Use Studio Undo or restore the original if any result regresses.

## Reproduce

Use the release [Luau CLI](https://github.com/luau-lang/luau/tree/658989e5a686c2983fc47bbf28c20a4733aef232). Tests compile and run only fixed synthetic input. The optional emit mode prints source fixtures.

```sh
luau -O2 tests/textwork.luau
luau -O2 tests/textwork.luau -a emit > text-fixtures.luau
luau-compile -O2 --null text-fixtures.luau
luau -O2 benches/textwork.luau -a raw
```

Measured on Linux x86-64, AMD EPYC 9V74, one pinned logical CPU, Luau `658989e`, `-O2`. The benchmark uses synthetic inventory names of 31 bytes each plus a newline. It warms up each method, alternates call order across 31 pairs and collects garbage before each timed batch. It checks total bytes and exact final text every batch. Times are milliseconds per batch from `os.clock()`, median with population SD in parentheses.

| Rows | Builds per batch | Original ms (SD) | Edited ms (SD) | Ratio |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 4,096 | 0.188 (0.081) | 0.372 (0.393) | 0.51× |
| 4 | 1,024 | 0.407 (0.965) | 0.644 (0.300) | 0.63× |
| 32 | 128 | 1.216 (0.908) | 0.404 (0.601) | 3.01× |
| 128 | 32 | 6.556 (2.060) | 0.626 (0.453) | 10.47× |
| 512 | 8 | 11.596 (5.638) | 0.442 (0.247) | 26.25× |
| 1,024 | 4 | 27.085 (5.044) | 0.503 (0.282) | 53.90× |
| 4,096 | 1 | 111.565 (20.146) | 0.751 (0.425) | 148.57× |

The last row is a 128 KiB stress case. Compare only within a row. Small-case variance is high. These timings cover building a string only. Roblox UI layout, rendering, native memory consumption and game FPS were not measured.
