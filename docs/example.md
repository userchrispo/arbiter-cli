## Arbiter review

` PetPlaza.rbxl ` · 3 scripts checked · 0 disabled · 0 waived

5 findings · 3 critical · 2 high · 0 medium

FAIL · 5 findings at high or above, excluding advisories and waivers.


### Critical · ARB-001 · Check the shop quantity on the server

- ` ServerScriptService/Economy/ShopHandler:6 ` (static check)

A purchase can leave the balance and inventory out of sync if the server accepts an invalid quantity.

**Review**  Validate a finite, positive whole quantity against the shop limit. Calculate price and available funds on the server.

**Verify**  Buy one item and a full stack. Check the exact balance and inventory change after each purchase.

### Critical · ARB-002 · Check text before saving player data

- ` ServerScriptService/Economy/RenamePet:6 ` (static check)

A malformed string can cause a save to fail and lose unrelated progress.

**Review**  Validate UTF-8 and enforce a suitable length limit before updating the profile. Handle failed saves.

**Verify**  Save a permitted name containing accented characters, rejoin and check that it loads unchanged.

### Critical · ARB-005 · Review the source of loaded code

- ` Workspace/OakTree/qPerfectionWeld:1 ` (static check)

A script can run code outside the files you reviewed. A loader by itself does not prove malicious intent.

**Review**  Confirm who owns the dependency and what it runs. Prefer a reviewed local module where practical.

**Verify**  In a separate copy, confirm the feature still works with the reviewed dependency.

### High · ARB-015 · Handle save failures

- ` ServerScriptService/Economy/RenamePet:6 ` (static check)

A data store request can fail. Showing a success message too early can hide lost progress.

**Review**  Protect the write with pcall, handle the result and keep pending data available for a safe retry.

**Verify**  Simulate a failed save with a test double. Confirm the UI reports the failure and progress survives a retry.

### High · ARB-016 · Review a server script in Workspace

- ` Workspace/OakTree/qPerfectionWeld:1 ` (static check)

An imported model may include active behavior. Its location alone does not tell you whether it belongs there.

**Review**  Check its owner and purpose. Move independent server logic to ServerScriptService if the model does not need to own it.

**Verify**  Check that the model still behaves as intended and the script runs only once.

_Rerun the same check after editing. Playtest the change in Studio before publishing._
