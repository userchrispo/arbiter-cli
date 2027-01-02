//! Editorial guidance shared by explain, terminal output and Markdown.
//! All fields are fixed text so project source cannot enter a shared summary.
use arbiter_taint::all_rules;
use std::io::{self, Write};

pub struct Guide {
    pub title: &'static str,
    pub why: &'static str,
    pub review: &'static str,
    pub verify: &'static str,
}

pub fn guide(id: &str) -> Option<Guide> {
    let (title, why, review, verify) = match id {
        "ARB-001" => (
            "Check the shop quantity on the server",
            "A purchase can leave the balance and inventory out of sync if the server accepts an invalid quantity.",
            "Validate a finite, positive whole quantity against the shop limit. Calculate price and available funds on the server.",
            "Buy one item and a full stack. Check the exact balance and inventory change after each purchase.",
        ),
        "ARB-002" => (
            "Check text before saving player data",
            "A malformed string can cause a save to fail and lose unrelated progress.",
            "Validate UTF-8 and enforce a suitable length limit before updating the profile. Handle failed saves.",
            "Save a permitted name containing accented characters, rejoin and check that it loads unchanged.",
        ),
        "ARB-003" => (
            "Keep trade and reward updates together",
            "While one request waits, another can see the same balance or pending reward.",
            "Serialize updates for the affected players, recheck the state and release the lock on every exit path.",
            "Complete a trade in a two-player playtest. Verify both inventories and check that the next trade can start.",
        ),
        "ARB-004" => (
            "Confirm the player is close enough",
            "A prompt on screen does not establish that a player can collect the item.",
            "Have the server check the character, target, allowed range and eligibility before granting the reward. The character's position comes from the player's client, so for valuable rewards also check on the server that the character could have moved there (speed since the last check).",
            "Walk up to the pickup. Confirm it becomes available at the intended range and grants once.",
        ),
        "ARB-005" => (
            "Review the source of loaded code",
            "A script can run code outside the files you reviewed. A loader by itself does not prove malicious intent.",
            "Confirm who owns the dependency and what it runs. Prefer a reviewed local module where practical.",
            "In a separate copy, confirm the feature still works with the reviewed dependency.",
        ),
        "ARB-006" => (
            "Grant each purchase receipt once",
            "Roblox can deliver a purchase receipt again. A repeated grant would give the player extra items.",
            "Keep the receipt ID and grant in the same durable update. Acknowledge only a completed or previously recorded purchase.",
            "Use a test receipt in an isolated test store. Reprocessing it should leave the balance unchanged.",
        ),
        "ARB-007" => (
            "Does the server need a reply?",
            "InvokeClient waits for the client code to return. A notification can stall the server task that sent it.",
            "For a one-way notice, use a RemoteEvent with FireClient and OnClientEvent. If a reply matters, design a timeout and fallback.",
            "Show the notice in Studio. Check that the correct player sees it once and the server can continue immediately.",
        ),
        "ARB-008" => (
            "Check where arrival data comes from",
            "A teleport can carry display information. Rewards and permissions need a trusted record.",
            "Look up the player's entitlement on the server before granting anything at the destination.",
            "In a published test experience, confirm the player keeps the expected inventory across places.",
        ),
        "ARB-009" => (
            "Review who controls the physics object",
            "Network ownership lets a client simulate the object's movement.",
            "Check ownership, proximity and the object's purpose on the server. Keep critical physics server-controlled where practical.",
            "Have two players take turns using the object. Check that ownership returns when the first player leaves.",
        ),
        "ARB-010" => (
            "Keep credentials out of replicated scripts",
            "Players can receive replicated code, including credentials embedded in it.",
            "Rotate any exposed credential. Use a server-side secret store and remove the value from replicated content.",
            "Check the client view in Studio for the old value and verify that the server integration still works.",
        ),
        "ARB-011" => (
            "Check the buffer before reading it",
            "A read outside the available bytes can stop the request midway.",
            "Validate the buffer type, offsets and required length before reading fields or changing game state.",
            "Use unit tests for a complete message and a short one. Only the complete message should update state.",
        ),
        "ARB-012" => (
            "Check positions before moving objects",
            "An invalid position can leave the object outside the playable world.",
            "Check every component for finite values and enforce the game's movement bounds on the server.",
            "Try a normal move and a move at the edge of the map. Confirm both views agree on the destination.",
        ),
        "ARB-013" => (
            "Coordinate parallel updates to shared data",
            "Two workers can read the same old value and overwrite one another's changes.",
            "Use an atomic SharedTable operation where it fits, or serialize the update through one owner.",
            "Run a known number of updates across your workers. Check the final total.",
        ),
        "ARB-014" => (
            "Keep cross-server changes consistent",
            "Separate reads and writes can lose another server's update.",
            "For a single key, use an atomic update with a retry-safe callback. Design explicit recovery for multi-key transfers.",
            "Check final totals in a test environment after both servers finish updating the same record.",
        ),
        "ARB-015" => (
            "Handle save failures",
            "A data store request can fail. Showing a success message too early can hide lost progress.",
            "Protect the write with pcall, handle the result and keep pending data available for a safe retry.",
            "Simulate a failed save with a test double. Confirm the UI reports the failure and progress survives a retry.",
        ),
        "ARB-016" => (
            "Review a server script in Workspace",
            "An imported model may include active behavior. Its location alone does not tell you whether it belongs there.",
            "Check its owner and purpose. Move independent server logic to ServerScriptService if the model does not need to own it.",
            "Check that the model still behaves as intended and the script runs only once.",
        ),
        "ARB-017" => (
            "Check how movement affects rewards",
            "A movement property alone may not establish that a player completed an objective.",
            "Use server-maintained progress and the game's movement rules when deciding eligibility.",
            "Complete the objective with and without a legitimate speed boost. Verify both outcomes on the server.",
        ),
        "ARB-018" => (
            "Recheck player state after a wait",
            "A player may leave or a profile may close while the script waits for another operation.",
            "Coordinate overlapping updates, then check the player and active profile again before committing changes.",
            "Leave and rejoin during a test save. Check the final balance and confirm the profile can be opened again.",
        ),
        "ARB-019" => (
            "Decide the outcome on the server",
            "When the client reports its own timing, score or hits, a modified client can always send the best result, even through a clamp.",
            "Compute the result from server state, such as when the action started and what the server saw, and use the client message only as a request.",
            "Play the minigame badly and well. Check that the reward follows what the server measured, not what the client said.",
        ),
        "ARB-020" => (
            "Search text literally",
            "Luau patterns backtrack. A short pattern sent by a client can keep a server busy for many seconds.",
            "Use string.find(text, query, 1, true), or escape the pattern with query:gsub(\"%p\", \"%%%0\") before matching.",
            "Search for text that contains punctuation such as .-%[ and check the result and that the server stays responsive.",
        ),
        "ARB-021" => (
            "Cap sizes that come from the client",
            "A client number can size a string, table, buffer or loop large enough to stall or exhaust the server.",
            "Check the type and an upper bound before allocating or looping. Give recursive walks a depth limit.",
            "Send the largest allowed value and check that the server responds quickly and the result is correct.",
        ),
        "ARB-022" => (
            "Grant purchases from the receipt",
            "A prompt-finished event does not prove that a purchase happened, and a modified client can fire it.",
            "Grant developer products in ProcessReceipt and check game passes with UserOwnsGamePassAsync on the server.",
            "Close the purchase prompt without buying. Check that nothing is granted, then buy in a test store and check one grant.",
        ),
        "ARB-023" => (
            "Check values before they reach saved data",
            "An unexpected type, a NaN, or a key the client picks can make the next save fail or grow the data until it no longer fits.",
            "Check the type and range of each value, build saved tables from checked fields, and accept only keys from a server table.",
            "Save, rejoin and check the data. Repeat after sending an unexpected value to the remote from a test client.",
        ),
        "ARB-024" => (
            "Compute damage on the server",
            "If the client sends the amount or the target, a modified client can hit anyone, from anywhere, for any amount.",
            "Take the damage from server-side weapon data and check the hit with a distance check or a server raycast.",
            "Hit a target at normal range and far away. Check that only the in-range hit counts and the damage matches the weapon.",
        ),
        "ARB-025" => (
            "Check which object the client named",
            "A remote can receive any replicated Instance, including other players and their characters.",
            "Resolve the object on the server, or check where it lives (IsDescendantOf, GetPlayerFromCharacter) and that the sender may change it.",
            "Use the feature on your own object, then try it on another player's object from a test client. Only the first should work.",
        ),
        "ARB-026" => (
            "Keep one callback per purchase or RemoteFunction",
            "Roblox runs only the last ProcessReceipt or OnServerInvoke assignment, so the checks or grants in the other callbacks never run.",
            "Assign the callback once and route by product id or arguments inside it.",
            "Buy each product in a test store, or call each RemoteFunction, and check that the right handler answers.",
        ),
        "ARB-027" => (
            "Check data before sending it to everyone",
            "Rebroadcasting client data makes the server a relay for crafted tables, huge strings or NaN.",
            "Check the type, size and content on the server, and send server-derived values where possible.",
            "Send an oversized or wrongly typed value from a test client and check that other clients never receive it.",
        ),
        "ARB-028" => (
            "Tie saved-data keys to the player",
            "If the client picks the DataStore key, one player can read, overwrite or wipe another player's data.",
            "Build keys on the server from the sender's UserId, or check that the key belongs to the sender before using it.",
            "From a test client, request another player's key and check that it is refused.",
        ),
        "ARB-029" => (
            "Filter text before others see it",
            "Roblox requires filtering text that players write before other players can see it, and removes experiences that skip it.",
            "Filter with TextService:FilterStringAsync in a pcall and show the filtered result, or nothing if filtering fails.",
            "Send a sign or message with a word the filter hides and check that other players see the filtered text.",
        ),
        "ARB-030" => (
            "Choose request URLs on the server",
            "If a client picks the URL, it can point your servers at any host or use up the shared HTTP request budget.",
            "Let the client send a key and look the URL up in a server table, or build it from a fixed host.",
            "Send an unexpected URL from a test client and check that the server refuses it without making a request.",
        ),
        "ARB-031" => (
            "Check the limit again when the receipt arrives",
            "A player can open a second prompt, or buy after the thing the prompt checked has changed, so a check made only before the prompt does not hold.",
            "Run the same check in ProcessReceipt before granting. The player has already paid, so when it fails grant something of equal value and still return PurchaseGranted.",
            "Open the prompt twice for a one-time product, buy both, and check that the second receipt does not grant the item again.",
        ),
        "ARB-032" => (
            "Time the step on the server",
            "If the client says when a timed step is over, it can say so at once and skip the wait.",
            "Record when the step started with os.clock() and ignore a completion that arrives before the minimum time.",
            "Send the completion right after the step starts from a test client and check that nothing moves on early.",
        ),
        "ARB-033" => (
            "Stop when a save fails to load",
            "If the game goes on with default data after a failed load, the next save writes those defaults over the player's real progress.",
            "On failure, retry with a backoff, then kick the player or mark the session as not loaded and skip its saves. Use defaults only when the load worked and found nothing.",
            "Make GetAsync fail in a test (for example with arbiter confirm's DataStore failure mode or a mock) and check that nothing is saved for that player.",
        ),
        "ARB-034" => (
            "Filter text inside pcall",
            "The text filter is a web call that can fail, and a failure outside pcall stops the handler or tempts a fallback to the raw text.",
            "Wrap FilterStringAsync and the getter in pcall, and show nothing when either fails.",
            "Make the filter call fail in a test and check that no text reaches other players.",
        ),
        "ARB-035" => (
            "Decode client JSON before changing anything",
            "Bad JSON makes JSONDecode throw, and a handler that already changed state stops halfway.",
            "Decode first inside pcall, check the result's shape, and change state only after that.",
            "Fire the remote with text that is not JSON and check that nothing changed.",
        ),
        "ARB-036" => (
            "Rate-limit remotes that make HTTP requests",
            "Every HTTP feature of the game shares 500 requests per minute, and one client firing a remote can use them up.",
            "Keep a per-player cooldown and a server-wide budget, and cache results where you can.",
            "Fire the remote many times a second from a test client and check that only a few requests go out.",
        ),
        "ARB-037" => (
            "Decide chat delivery from server state",
            "The sender's client sets a chat message's Metadata, so it can claim anything.",
            "Use the sender's UserId, team or server-set attributes in ShouldDeliverCallback, and keep Metadata for display.",
            "Send a message with made-up Metadata from a test client and check that delivery does not change.",
        ),
        _ => return None,
    };
    Some(Guide {
        title,
        why,
        review,
        verify,
    })
}

pub fn explain(id: &str) -> Result<(), String> {
    let rule = all_rules()
        .into_iter()
        .find(|r| r.id.eq_ignore_ascii_case(id))
        .ok_or_else(|| format!("unknown rule {id:?}. Run `arbiter rules` to list IDs."))?;
    let g = guide(rule.id).ok_or_else(|| format!("missing guide for {}", rule.id))?;
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{}  {}  /  {}\n{}\n\n{}\n\nReview\n  {}\n\nVerify\n  {}",
        rule.id,
        rule.severity.as_str(),
        rule.category,
        g.title,
        g.why,
        g.review,
        g.verify
    )
    .map_err(|e| e.to_string())
}

#[test]
fn all_rules_have_review_and_verification_steps() {
    for rule in all_rules() {
        let g = guide(rule.id).expect(rule.id);
        assert!(!g.review.is_empty() && !g.verify.is_empty());
    }
}
