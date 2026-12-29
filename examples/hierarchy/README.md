# When does a descendant counter help?

A diagnostic that counts loaded BaseParts on every refresh can spend most of its time rebuilding the same list. This isolated experiment compares a fresh traversal to maintaining a count from ancestry signals. It leaves Arbiter, the Studio plugin and all game objects unchanged.

**Use only for diagnostic counts after signals have drained.** Never use this counter to drive animation, rendering, physics, game decisions or persisted state. It cannot supply an ordered list or an immediate view of the tree. If you need either, keep the appropriate existing query. For a single check, simply count the descendants.

## Run the synthetic tests

Use the [official Luau CLI](https://github.com/luau-lang/luau) from the repository root. These files need no game, account, API key or network connection.

```sh
luau -O2 examples/hierarchy/test.luau
luau -O2 examples/hierarchy/bench.luau -a baseline
luau -O2 examples/hierarchy/bench.luau
```

The first command checks identity, duplicate names and events, reordering, stream-out and re-entry, deferred delivery, repeated stop, failed startup and the retention cap. An additional 200 mixed change batches verify counts and identities against fresh traversal. The second command runs the reference only. The third alternates both methods and asserts identical counts at every read, including under complete replacement.

## What was measured

The fixture represents the descendants of one root as a flat array of 8,192 synthetic objects. A snapshot clones the array. The reference counts every matching object on each read. The observer connects three signals, takes one initial snapshot, records identities, handles every replacement as a removal and addition, then disconnects. Both methods perform the same replacements in the same order and pay the fixture's event dispatch cost. The simulation uses immediate callbacks. The separate deferred-delivery test deliberately demonstrates a stale read.

A Linux x86-64 release build of [Luau 658989e](https://github.com/luau-lang/luau/commit/658989e5a686c2983fc47bbf28c20a4733aef232) ran with `-O2` on a shared cloud host. Each workload used one warmup pair followed by 31 measured pairs in alternating order. Times are **milliseconds per entire simulated session** from `os.clock()`, including initialization, updates, reads and cleanup. Scene generation and equality checks are outside the timer. The ratio divides the two medians.

| Reads | Replacements per read | Recount median ± SD | Index median ± SD | Recount / index |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | 0.510 ± 0.111 | 1.576 ± 0.242 | 0.32× |
| 240 | 4 | 104.265 ± 20.481 | 1.977 ± 2.507 | 52.73× |
| 24 | 8,192 | 40.821 ± 6.918 | 87.692 ± 16.151 | 0.47× |

With sparse changes, the reference visited 1,966,080 snapshot entries. The observer visited 8,192 at startup and handled 1,920 notifications. The observer lost on single reads and full replacement. A noisier 15-pair pilot showed 90.98× for sparse changes. Host contention and garbage collection can affect small measurements. Use the 31-pair result above and remeasure locally.

**These numbers are a Luau algorithm microbenchmark.** The fixture uses tables in place of Instances and simulated signal delivery. It cannot measure Roblox traversal, scheduling, object allocation, client streaming, frame time or GPU performance. No actual game speedup is established.

## Optional Studio verification

Only try this on a disposable Studio test place. The standalone harness files use CLI imports. Copy only [BasePartCounter.luau](BasePartCounter.luau) into a ModuleScript named `BasePartCounter` in ServerStorage. Choose a small disposable Folder named `TestArea` in Workspace. The following is a server-side example for a Studio playtest. It checks a settled scene once, with no background loop.

```luau
local run = game:GetService("RunService")
assert(run:IsStudio() and run:IsRunning() and run:IsServer())
local observe = require(game:GetService("ServerStorage").BasePartCounter)
local area = workspace.TestArea
local counter = observe(area, 2048)
local count = counter.read()
counter.stop()
assert(count ~= nil, "Counter reached its limit or stopped")
print("Loaded BaseParts", count)
```

The root itself is excluded. The limit accepts integers from 1 to 65,536. Passing the limit during initial population or any later event invalidates the entire count. Both `read()` and `contains(instance)` return `nil` after invalidation or stop. The cap bounds tracked identities. **The initial GetDescendants array is still proportional to the whole subtree**, including non-part objects. Choose a small scoped root and budget for this transient allocation and the retained identity table.

For a longer controlled comparison, keep ownership of the handle and call **`counter.stop()` before destroying the observer script, root or containing objects** and on every error path. Cleanup disconnects the three listeners and releases membership. The root's Destroying event is a fallback. Deferred delivery can occur too late for the owner's own cleanup code. Remove the temporary ModuleScript after testing.

1. At quiet checkpoints, compare `read()` and `contains(instance)` against a fresh traversal. Test additions, removal of a model with children, rapid reparenting and replacement by a different object with the same name. The comparison itself adds work. Exclude it from timing runs.
2. Repeat with immediate and deferred signals. A removal event can precede the parent change. Deferred delivery can also lag a change. Check agreement after delivery and record any stale reads. Reject this approach if the consumer requires immediate consistency.
3. In a separate client-only Studio fixture, make the module available to the test client and exercise streaming. The count reflects only locally loaded descendants. A stream-out can be temporary. Verify re-entry and check for stale references.
4. Compare repeated sessions on the same device and scene using Studio profiling. Include startup, rapid churn, memory after cleanup and frame-time tails. Keep the original query if the measured tradeoff or observable behavior is worse.

See the Roblox references for [GetDescendants](https://create.roblox.com/docs/reference/engine/classes/Instance#GetDescendants), [DescendantAdded](https://create.roblox.com/docs/reference/engine/classes/Instance#DescendantAdded), [DescendantRemoving](https://create.roblox.com/docs/reference/engine/classes/Instance#DescendantRemoving), [Destroying](https://create.roblox.com/docs/reference/engine/classes/Instance#Destroying), [deferred events](https://create.roblox.com/docs/scripting/events/deferred) and [streaming](https://create.roblox.com/docs/workspace/streaming).
