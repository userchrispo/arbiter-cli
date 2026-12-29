# Avoid repeated searches in a long list

Consider an inventory with several copies of the same badge. The menu shows each name once, in the order it first appeared. This loop searches all the names it has kept so far before adding another.

```luau
local out = {}
for _, item in ipairs(items) do
    if not table.find(out, item) then
        table.insert(out, item)
    end
end
```

When many names differ, the last search can inspect thousands of earlier names. The [UniqueList preview](../studio-plugin/UniqueWork.luau) remembers previously encountered names and numeric IDs in a temporary lookup table while building the same ordered list. Each ordinary name or number then needs one lookup instead of a growing search. The temporary table goes out of scope at the end of this loop. It uses extra memory proportional to the number of distinct eligible values.

**Try this only when a large list with many distinct names or IDs is rebuilt often.** Skip tiny lists, lists that mostly repeat a few values, and lists of instances. Measure the part of the game that builds the list. This rule cannot tell whether an inventory causes a pause in your game.

## Scope and safeguards

The module has no Studio or networking dependencies. Its `find(source)` function returns a preview plan or `nil, reason`. The plan includes the original six lines, proposed block, one-based starting line, full replacement, stable kind, title, explanation and test advice. A compatible host is responsible for permission checks, presenting the preview, detecting concurrent edits, explicit approval, undo and rollback. This module never runs project code.

- The input must be an identifier. The destination must be an empty, fresh local declared just before the loop. Only the six-line `ipairs` shape above and the corresponding `table.find(...) == nil` test qualify. Spacing, names and indentation may vary. Outside bytes and LF or CRLF line endings are preserved.
- The generated code evaluates the input once. It uses a temporary lookup only for ordinary tables with raw length at least 128. The threshold is a heuristic. The actual loop still stops at the first absent array entry. The original search runs for smaller tables and inputs with metatables.
- Only strings and non-NaN numbers use the lookup. The original `table.find` handles all other values, including instances, tables with custom equality, vectors, false and NaN. Table keys would otherwise mishandle equality or fail on NaN. Numeric zero and negative zero share an entry while the stored value retains its original sign. The output is never enumerated from the lookup.
- Luau documents [iteration, raw length and table.find](https://luau.org/library/). The standalone VM implements [the raw and equality-aware search paths](https://github.com/luau-lang/luau/blob/658989e5a686c2983fc47bbf28c20a4733aef232/VM/src/ltablib.cpp#L598) and [type-specific equality](https://github.com/luau-lang/luau/blob/658989e5a686c2983fc47bbf28c20a4733aef232/VM/src/lvmutils.cpp#L413).
- Conservative checks reject ambiguous globals and bindings, debug access, multiline strings and comments, interpolation, multiple matches, broken delimiters, mixed line endings and unsupported layouts. File limits include 128 KiB, 4,096 lines, 1,024 bytes per line, 128 nested groups and 180 non-keyword identifiers across the file. This last bound leaves room for the two new locals, at the cost of skipping larger scripts.
- Start with a valid working script, standard library functions and an ordinary environment. This recognizer cannot validate a whole program or rule out observation of line numbers, memory use or garbage collection by other code. Avoid changing scripts sensitive to those effects or using weak data.

## Reproduce the standalone comparison

Use a release [Luau CLI](https://github.com/luau-lang/luau) from the repository root.

```sh
luau-compile --null studio-plugin/UniqueWork.luau tests/unique.luau benches/unique.luau
luau -O0 tests/unique.luau
luau -O2 tests/unique.luau
luau -O2 benches/unique.luau
```

The [tests](../tests/unique.luau) compile both sides of 36 source pairs and compare 1,044 outcomes, including object identity and equality call order. Other fixtures exercise mutation and errors inside custom equality and reject 87 unsupported inputs. Only fixed synthetic test strings are executed.

The [benchmark](../benches/unique.luau) builds a list, removes duplicates, and reads up to eight items. It checks every ordered result before timing and a checksum in every batch. Both constructors are statically compiled to preserve builtin optimizations. Linux x86-64, one pinned logical CPU, AMD EPYC 9V74, Luau 658989e release at -O2, one warmup per arm, 31 alternating pairs, full collection before each timed batch. Times are median ms per batch with population SD in parentheses.

| Inputs per build | Distinct | Builds | Repeated search | Guarded lookup | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: |
| 8 names | 8 | 2,048 | 1.382 (0.445) | 1.731 (0.519) | 0.80× |
| 128 names | 128 | 128 | 1.792 (0.303) | 1.192 (0.361) | 1.50× |
| 4,096 names | 4 | 4 | 0.416 (0.142) | 0.355 (0.295) | 1.17× |
| 4,096 names | 1,024 | 4 | 8.470 (1.806) | 0.699 (0.216) | 12.11× |
| 4,096 names | 4,096 | 4 | 34.096 (9.949) | 1.972 (0.648) | 17.29× |
| 4,096 numeric IDs | 4,096 | 4 | 44.739 (9.760) | 0.789 (0.243) | 56.72× |
| 16,384 names | 16,384 | 1 | 136.216 (20.772) | 1.888 (0.700) | 72.15× |

The eight-item case remained slower even with the short-input fallback. With 4,096 names and only four distinct values the timings were noisy and close. The 1,024-distinct-name case repeated at 8.007 → 0.668 ms (SD 1.260 → 0.378) across another 31 pairs. This exercise measures synthetic Luau work. No engine, interface drawing, device FPS or memory savings were measured.

## Verify in a saved project

Keep a development copy. Compare the exact output order, duplicates, missing entries, selected item and the first and last visible inventory pages. Check Script Analysis. Record the same action several times in Studio Script Profiler before and after the edit, with the same content, device and graphics. Check memory pressure and frame times while scrolling. Restore your original script if behavior changes or the measured benefit is unreliable.
