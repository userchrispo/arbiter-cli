# Build a newest-first list with fewer moves

A shop may receive items oldest first and display the newest item at the top. If the code puts every card at the front, each new card pushes every earlier card back one place. On long lists, those repeated moves can leave less time for the rest of an update.

[TableWork](../studio-plugin/TableWork.luau) can preview a different approach. Add each card at the end, then turn the list around once. No cards are removed. The original loop still reads the same items in the same order.

## Before

```luau
local newest = {}
for _, card in ipairs(cards) do
    table.insert(newest, 1, card)
end
```

## After

```luau
local newest = {}
for _, card in ipairs(cards) do
    table.insert(newest, card)
end
for lo = 1, #newest / 2 do
    local hi = #newest + 1 - lo
    newest[lo], newest[hi] = newest[hi], newest[lo]
end
```

For 4,096 items, front insertion moves 8,386,560 earlier entries. This follows from adding the numbers from 0 through 4,095. The changed loop swaps 2,048 pairs after appending. Both still allocate the result and incur normal array growth. These are counts of operations, not frame timings. A tiny list may show little or no visible difference.

## Scope and safety

`TableWork.find(source)` returns a preview with kind `ArrayReverse`, a one-based starting line, the exact before and after blocks, full proposed source, and short guidance. An unsupported script returns nil and a reason. The module has no editor permissions, network calls or project-code execution. Studio integration is separate.

- An empty local table must appear directly above a two-variable `ipairs` or `pairs` loop over one named table, or the result of `folder:GetChildren()` or `folder:GetDescendants()` on a named receiver. The exact header stays in place, including the single hierarchy read. The loop's only statement must insert the current key or value at index 1. These four lines must be consecutive and carry no trailing comments. The destination cannot be the input or a loop variable. The first qualifying loop is offered.
- The fresh table cannot escape before the reversal. Standard `ipairs` stops at the first missing value. Standard `pairs` visits existing entries only. Both provide a non-nil key and value on every yielded step. The new traversal keeps these semantics and preserves repeated values and object references. It does not assume any specific order for dictionary keys.
- The review excludes common ways to change built-ins, debug access, multiline tokens, interpolation and ambiguous declarations. It checks delimiters conservatively. It cannot establish that arbitrary surrounding code is valid. Limits include 128 KiB per source, 4,096 lines, 1,024 bytes per line, depth 128, a 21-byte destination name and 400 bytes per displayed block.
- Use a working script with standard functions and stable, strongly held inputs. For a hierarchy read, verify the receiver is a normal Roblox instance. Skip weak tables, externally altered environments, code that observes GC timing or relies on line numbers, and code near compiler limits. Additional source lines change diagnostic positions. No project code should be run during preview.

**Verify in a saved copy.** Use Script Profiler to check whether this list builder is expensive. Review the proposed edit and check Studio Script Analysis. Repeat the same action. Compare the first, middle and last items, duplicates, counts, click targets, animation and timing, including empty and uneven lists. Keep an original copy for rollback if any result differs or costs increase.

## Reproduce

Run from the repository root with the release [Luau CLI](https://github.com/luau-lang/luau/tree/658989e5a686c2983fc47bbf28c20a4733aef232).

```sh
luau-compile -O2 --null studio-plugin/TableWork.luau tests/tablework.luau benches/tablework.luau
luau -O2 tests/tablework.luau
luau -O2 benches/tablework.luau
```

The synthetic fixture builds newest-first inventory lists of table references and reads up to eight visible card IDs. Before timing, each output position is compared by identity against the expected card. Weighted checksums are checked for every sample. Both functions are statically compiled. An initial dynamic test used `loadstring`, which [disables the optimized environment](https://github.com/luau-lang/luau/blob/658989e5a686c2983fc47bbf28c20a4733aef232/CLI/src/Repl.cpp#L106-L115). Only the correctness tests use generated fixture strings.

Linux x86-64, AMD EPYC 9V74, one pinned logical CPU, release Luau `658989e` with `-O2`. One warmup per path and 31 alternating pairs per case, with collection before each timed batch. Each row shows median milliseconds per batch with sample standard deviation in parentheses.

| Cards per list | Lists per batch | Front insertion, ms | Append then reverse, ms | Ratio |
| ---: | ---: | ---: | ---: | ---: |
| 8 | 2,048 | 1.452 (0.410) | 1.090 (0.384) | 1.33× |
| 64 | 256 | 1.443 (0.816) | 0.796 (0.526) | 1.81× |
| 256 | 64 | 1.608 (0.504) | 0.543 (0.181) | 2.96× |
| 1,024 | 16 | 4.012 (0.986) | 0.502 (0.182) | 7.99× |
| 4,096 | 4 | 13.188 (2.424) | 0.433 (0.211) | 30.44× |
| 16,384 | 1 | 51.534 (13.098) | 0.597 (0.232) | 86.37× |

Compare only within each row. The final two are stress cases. These timings exclude Roblox rendering, UI creation, asset loading and actual game behavior. No game FPS, CPU percentage or memory saving was measured.

## Sources

- [Roblox table.insert](https://create.roblox.com/docs/reference/engine/libraries/table#insert) and [Luau implementation](https://github.com/luau-lang/luau/blob/658989e5a686c2983fc47bbf28c20a4733aef232/VM/src/ltablib.cpp#L219-L247) document positional insertion and show the existing entries moving.
- [Luau iterators](https://github.com/luau-lang/luau/blob/658989e5a686c2983fc47bbf28c20a4733aef232/VM/src/lbaselib.cpp#L211-L251) and [optimization guidance](https://github.com/luau-lang/site/blob/a7e2295add83030279627dfbc8ed7c1c2bbd1bd6/src/content/docs/guides/performance.md#L106-L136) inform the restriction to built-in iterators and appending with `table.insert`.
