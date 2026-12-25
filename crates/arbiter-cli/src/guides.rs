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
            "Have the server check the character, target, allowed range and eligibility before granting the reward.",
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
