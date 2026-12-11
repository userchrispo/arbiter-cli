# Tow That Car-style fixture

A trimmed, rewritten model of the handler shapes in Tow That Car (not game code).
Both variants hold the same handlers:

- `PullService.commit`: a reward bonus graded from a client timing cursor, reached through a
  wrapper that runs it with `task.spawn` (ARB-019).
- `PullService.grabResult`: a luck roll from a client hit count, clamped and sometimes zeroed (ARB-019).
- `YardService.sell`: a sale at the yard's sell counter with no distance check (ARB-004, economy).
- `YardService.claimTip`: the same kind of action with a distance check (no finding).

`direct/` wires each handler to its own remote. `dispatch/` registers them through an
`onIntent` dispatcher, as Tow That Car does, and needs action-dispatch following.
