//! Precision and recall fixtures. Each case states the rules that must fire
//! and the rules that must stay silent for one server script.
use arbiter_dom::{ExecContext, ProjectGraph, ScriptUnit};
use arbiter_taint::scan_project;

fn script(name: &str, source: &str) -> ScriptUnit {
    ScriptUnit {
        id: name.into(),
        name: format!("{name}.server.luau"),
        roblox_path: format!("ServerScriptService/{name}.server.luau"),
        disk_path: None,
        exec_context: ExecContext::Server,
        source: source.into(),
        top_service: "ServerScriptService".into(),
        disabled: false,
        is_in_workspace: false,
    }
}

fn graph(scripts: Vec<ScriptUnit>) -> ProjectGraph {
    ProjectGraph {
        target_name: "fixtures".into(),
        source_format: "test".into(),
        scripts,
        remotes: Vec::new(),
        blink_files: Vec::new(),
        zap_files: Vec::new(),
        server_authority: false,
        config: Default::default(),
    }
}

fn ids(source: &str) -> Vec<String> {
    scan_project(&graph(vec![script("Case", source)]))
        .findings
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

#[track_caller]
fn expect(source: &str, present: &[&str], absent: &[&str]) {
    let found = ids(source);
    for id in present {
        assert!(
            found.iter().any(|f| f == id),
            "expected {id} in {found:?} for:\n{source}"
        );
    }
    for id in absent {
        assert!(
            !found.iter().any(|f| f == id),
            "unexpected {id} in {found:?} for:\n{source}"
        );
    }
}

#[test]
fn arb001_guards_are_scoped_to_the_handler_that_owns_the_sink() {
    // Fully guarded handler: no finding.
    expect(
        r#"
Buy.OnServerEvent:Connect(function(player, qty)
    if typeof(qty) ~= "number" or qty ~= qty or qty <= 0 or qty > 99 or math.floor(qty) ~= qty then
        return
    end
    player.leaderstats.Coins.Value -= qty * 10
end)
"#,
        &[],
        &["ARB-001"],
    );
    // A guard in handler A must not vouch for handler B.
    expect(
        r#"
A.OnServerEvent:Connect(function(player, count)
    if typeof(count) ~= "number" or count ~= count then return end
end)
B.OnServerEvent:Connect(function(player, count)
    player.leaderstats.Gems.Value += count
end)
"#,
        &["ARB-001"],
        &[],
    );
    // Constant rewards are not client-controlled quantities.
    expect(
        r#"
Collect.OnServerEvent:Connect(function(player, chest)
    player.leaderstats.Coins.Value += 50
end)
"#,
        &[],
        &["ARB-001"],
    );
}

#[test]
fn connecting_expression_is_not_part_of_the_handler_body() {
    // The remote's name (`GrantCoins`) must not turn the header into a sink.
    expect(
        r#"
GrantCoins.OnServerEvent:Connect(function(player, qty)
    print(qty)
end)
"#,
        &[],
        &["ARB-001"],
    );
    // HttpService:GetAsync is not a DataStore key.
    expect(
        r#"
Fetch.OnServerInvoke = function(player, url)
    return HttpService:GetAsync(url)
end
"#,
        &[],
        &["ARB-015"],
    );
}

#[test]
fn arb001_follows_named_handlers_knit_methods_aliases_and_t_validators() {
    expect(
        r#"
local function onBuy(player, itemId, amount)
    local total = amount * 5
    player.leaderstats.Cash.Value -= total
end
Buy.OnServerEvent:Connect(onBuy)
"#,
        &["ARB-001"],
        &[],
    );
    expect(
        r#"
function ShopService.Client:Purchase(player, qty)
    profile.Data.Gold -= qty
end
"#,
        &["ARB-001"],
        &[],
    );
    expect(
        r#"
Buy.OnServerEvent:Connect(function(player, qty)
    if not t.integer(qty) or qty < 1 or qty > 10 then return end
    player.leaderstats.Coins.Value -= qty
end)
"#,
        &[],
        &["ARB-001"],
    );
}

#[test]
fn arb002_only_flags_string_capable_values_that_are_persisted() {
    // A number saved next to an unrelated `player.Name` is not a string sink.
    expect(
        r#"
local Store = game:GetService("DataStoreService"):GetDataStore("Settings")
Save.OnServerEvent:Connect(function(player, volume)
    if typeof(volume) ~= "number" or volume ~= volume then return end
    print(player.Name)
    pcall(function() Store:SetAsync(tostring(player.UserId), volume) end)
end)
"#,
        &[],
        &["ARB-002"],
    );
    expect(
        r#"
Rename.OnServerEvent:Connect(function(player, petId, newName)
    if typeof(newName) ~= "string" then return end
    profile.Data.Pets[petId].Name = newName
end)
"#,
        &["ARB-002"],
        &[],
    );
    expect(
        r#"
Rename.OnServerEvent:Connect(function(player, newName)
    if typeof(newName) ~= "string" or not utf8.len(newName) or #newName > 20 then return end
    profile.Data.Nickname = newName
end)
"#,
        &[],
        &["ARB-002"],
    );
}

#[test]
fn arb003_lock_detection_matches_identifiers_not_substrings() {
    expect(
        r#"
local unlockedRewards = {}
Claim.OnServerEvent:Connect(function(player)
    task.wait(1)
    player.leaderstats.Coins.Value += 10
end)
"#,
        &["ARB-003"],
        &[],
    );
    expect(
        r#"
local claimLocks = {}
Claim.OnServerEvent:Connect(function(player)
    if claimLocks[player] then return end
    claimLocks[player] = true
    task.wait(1)
    claimLocks[player] = nil
end)
"#,
        &[],
        &["ARB-003"],
    );
}

#[test]
fn arb008_flags_join_data_reads_not_outgoing_teleport_data() {
    expect(
        r#"
local opts = Instance.new("TeleportOptions")
opts:SetTeleportData({ map = "desert" })
TeleportService:TeleportAsync(123, { player }, opts)
"#,
        &[],
        &["ARB-008"],
    );
    expect(
        r#"
local data = player:GetJoinData().TeleportData
player.leaderstats.Coins.Value = data.coins
"#,
        &["ARB-008"],
        &[],
    );
}

#[test]
fn arb012_tracks_the_client_parameter_not_variable_names() {
    expect(
        r#"
Move.OnServerEvent:Connect(function(player, cf)
    player.Character:PivotTo(cf)
end)
"#,
        &["ARB-012"],
        &[],
    );
    expect(
        r#"
Move.OnServerEvent:Connect(function(player, pos)
    if typeof(pos) ~= "Vector3" or pos ~= pos then return end
    player.Character:MoveTo(pos)
end)
"#,
        &["ARB-012"],
        &[],
    );
    // `pos ~= pos` rules out NaN only; an infinite position still flings the
    // character, so the finding stays and names only the missing infinity check.
    let report = scan_project(&graph(vec![script(
        "Move",
        "Move.OnServerEvent:Connect(function(player, pos)\n    if typeof(pos) ~= \"Vector3\" or pos ~= pos then return end\n    player.Character:MoveTo(pos)\nend)\n",
    )]));
    let f = report
        .findings
        .iter()
        .find(|f| f.rule_id == "ARB-012")
        .expect("ARB-012");
    assert_eq!(f.remaining_taint, vec!["MAY_BE_INF".to_string()]);
}

#[test]
fn arb028_detects_client_controlled_datastore_keys() {
    expect(
        r#"
local Store = game:GetService("DataStoreService"):GetDataStore("Guilds")
Load.OnServerInvoke = function(player, guildKey)
    local ok, data = pcall(function()
        return Store:GetAsync("guild_" .. guildKey)
    end)
    return data
end
"#,
        &["ARB-028"],
        &[],
    );
    expect(
        r#"
local Store = game:GetService("DataStoreService"):GetDataStore("Slots")
Load.OnServerInvoke = function(player, slot)
    local ok, data = pcall(function()
        return Store:GetAsync(player.UserId .. "_" .. slot)
    end)
    return data
end
"#,
        &[],
        &["ARB-028"],
    );
}

#[test]
fn arb024_flags_client_authoritative_damage() {
    expect(
        r#"
Hit.OnServerEvent:Connect(function(player, humanoid, damage)
    humanoid:TakeDamage(damage)
end)
"#,
        &["ARB-024"],
        &[],
    );
    expect(
        r#"
Hit.OnServerEvent:Connect(function(player, target)
    local root = player.Character.HumanoidRootPart
    if (root.Position - target.Parent.HumanoidRootPart.Position).Magnitude > 12 then return end
    target:TakeDamage(WEAPON_DAMAGE)
end)
"#,
        &[],
        &["ARB-024"],
    );
}

#[test]
fn arb025_flags_unverified_client_instances() {
    expect(
        r#"
Admin.OnServerEvent:Connect(function(player, target, cmd)
    if cmd == "kick" then target:Kick("bye") end
end)
"#,
        &["ARB-025"],
        &[],
    );
    expect(
        r#"
Drop.OnServerEvent:Connect(function(player, tool)
    if typeof(tool) ~= "Instance" or not tool:IsDescendantOf(player.Backpack) then return end
    tool:Destroy()
end)
"#,
        &[],
        &["ARB-025"],
    );
    expect(
        r#"
Admin.OnServerEvent:Connect(function(player, target)
    if not isAdmin(player) then return end
    target:Kick("bye")
end)
"#,
        &[],
        &["ARB-025"],
    );
}

#[test]
fn arb026_flags_competing_process_receipt_callbacks() {
    let receipt = |name: &str| {
        script(
            name,
            "MarketplaceService.ProcessReceipt = function(info)\n    if seen[info.PurchaseId] then return Enum.ProductPurchaseDecision.PurchaseGranted end\nend\n",
        )
    };
    let two = scan_project(&graph(vec![receipt("A"), receipt("B")]));
    assert_eq!(
        two.findings
            .iter()
            .filter(|f| f.rule_id == "ARB-026")
            .count(),
        2
    );
    let one = scan_project(&graph(vec![receipt("A")]));
    assert!(!one.findings.iter().any(|f| f.rule_id == "ARB-026"));
}

#[test]
fn arb005_flags_remote_controlled_code_loading() {
    expect(
        r#"
Load.OnServerEvent:Connect(function(player, assetId)
    local module = require(assetId)
end)
"#,
        &["ARB-005"],
        &[],
    );
    expect(
        r#"
Load.OnServerEvent:Connect(function(player, name)
    local module = Modules:FindFirstChild(name)
    if module then require(Modules:FindFirstChild(name)) end
end)
"#,
        &[],
        &["ARB-005"],
    );
}

#[test]
fn arb027_is_advisory_and_respects_validation() {
    let report = scan_project(&graph(vec![script(
        "Relay",
        "Chat.OnServerEvent:Connect(function(player, msg)\n    Chat:FireAllClients(player, msg)\nend)\n",
    )]));
    let f = report
        .findings
        .iter()
        .find(|f| f.rule_id == "ARB-027")
        .expect("ARB-027");
    assert_eq!(f.confidence, arbiter_taint::Confidence::Advisory);
    expect(
        r#"
Chat.OnServerEvent:Connect(function(player, msg)
    if typeof(msg) ~= "string" or #msg > 200 then return end
    Chat:FireAllClients(player, msg)
end)
"#,
        &[],
        &["ARB-027"],
    );
}

#[test]
fn arb005_and_arb010_catch_obfuscation_and_session_cookies() {
    expect("local f = getfenv\n", &["ARB-005"], &[]);
    expect(
        "local id = 4891230123\nlocal m = require(id)\n",
        &["ARB-005"],
        &[],
    );
    expect("local s = (\"gnirtsdaol\"):reverse()\n", &["ARB-005"], &[]);
    expect(
        "local m = require(script.Parent.Module)\n",
        &[],
        &["ARB-005"],
    );
    let report = scan_project(&graph(vec![script(
        "Bot",
        "local cookie = \"_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you|_ABC\"\n",
    )]));
    let f = report
        .findings
        .iter()
        .find(|f| f.rule_id == "ARB-010")
        .expect("ARB-010");
    assert!(
        !f.code_excerpt.contains("ABC"),
        "cookie must be redacted from the report"
    );
}

#[test]
fn unparseable_scripts_fall_back_to_textual_handlers() {
    // Missing `end)` makes full_moon reject the file.
    expect(
        "Buy.OnServerEvent:Connect(function(player, qty)\n    player.leaderstats.Coins.Value -= qty\n",
        &["ARB-001"],
        &[],
    );
}

#[test]
fn new_handler_rules_stay_quiet_on_server_data_and_flag_lookups_by_client_name() {
    // Damage from a server weapon table, picked by the client's weapon name.
    expect(
        r#"
local Weapons = { Sword = { Damage = 10 } }
Swing.OnServerEvent:Connect(function(player, weaponName)
    local weapon = Weapons[weaponName]
    if not weapon then return end
    local hum = player.Character.Humanoid
    hum:TakeDamage(weapon.Damage)
end)
"#,
        &[],
        &["ARB-024"],
    );
    // A clamped client amount is still the client's choice.
    expect(
        r#"
Hit.OnServerEvent:Connect(function(player, target, amount)
    if (player.Character.HumanoidRootPart.Position - target.Parent.HumanoidRootPart.Position).Magnitude > 10 then return end
    target:TakeDamage(math.clamp(amount, 0, 25))
end)
"#,
        &["ARB-024"],
        &[],
    );
    // An object found by a client-chosen name is still a client-chosen object.
    expect(
        r#"
Remove.OnServerEvent:Connect(function(player, name)
    local obj = workspace.Builds:FindFirstChild(name)
    if obj then obj:Destroy() end
end)
"#,
        &["ARB-025"],
        &[],
    );
    expect(
        r#"
Remove.OnServerEvent:Connect(function(player, name)
    local obj = workspace.Builds:FindFirstChild(name)
    if obj and obj:GetAttribute("Owner") == player.UserId and obj:IsDescendantOf(workspace.Builds) then
        obj:Destroy()
    end
end)
"#,
        &[],
        &["ARB-025"],
    );
    // A slot from a fixed server list cannot reach another player's key.
    expect(
        r#"
local Store = game:GetService("DataStoreService"):GetDataStore("Saves")
local SLOTS = { "a", "b", "c" }
Load.OnServerInvoke = function(player, slot)
    if not table.find(SLOTS, slot) then return end
    return Store:GetAsync("save_" .. slot)
end
"#,
        &[],
        &["ARB-028"],
    );
    // A single ProcessReceipt, a module require by path and a typed relay are fine.
    expect(
        r#"
local Modules = game:GetService("ServerStorage").Modules
Pick.OnServerEvent:Connect(function(player, choice)
    if typeof(choice) ~= "number" then return end
    Pick:FireAllClients(player, choice)
    local m = require(Modules.Shop)
end)
"#,
        &[],
        &["ARB-005", "ARB-026", "ARB-027"],
    );
}

#[test]
fn arb026_flags_a_replaced_on_server_invoke_callback() {
    let a = script(
        "Shop",
        "local GetPrice = Remotes:WaitForChild(\"GetPrice\")\nGetPrice.OnServerInvoke = function(player, id)\n    if typeof(id) ~= \"string\" then return end\n    return Prices[id]\nend\n",
    );
    let b = script(
        "Debug",
        "local GetPrice = Remotes:WaitForChild(\"GetPrice\")\nGetPrice.OnServerInvoke = function(player, id)\n    return Prices[id]\nend\n",
    );
    let other = script(
        "Other",
        "local rf = Remotes.Thing\nrf.OnServerInvoke = function(player) return 1 end\n",
    );
    let other2 = script(
        "Other2",
        "local rf = Remotes.Other\nrf.OnServerInvoke = function(player) return 2 end\n",
    );
    let report = scan_project(&graph(vec![a, b, other, other2]));
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ARB-026")
        .map(|f| f.roblox_path.clone())
        .collect();
    assert_eq!(hits.len(), 2, "{hits:?}");
    assert!(hits
        .iter()
        .all(|p| p.contains("Shop") || p.contains("Debug")));
}

#[test]
fn arb029_flags_unfiltered_text_shown_to_others() {
    expect(
        r#"
Sign.OnServerEvent:Connect(function(player, text)
    if typeof(text) ~= "string" or #text > 100 then return end
    workspace.Board.SurfaceGui.Label.Text = text
end)
"#,
        &["ARB-029"],
        &[],
    );
    expect(
        r#"
local TextService = game:GetService("TextService")
Sign.OnServerEvent:Connect(function(player, text)
    if typeof(text) ~= "string" or #text > 100 then return end
    local ok, result = pcall(function()
        return TextService:FilterStringAsync(text, player.UserId)
    end)
    if not ok then return end
    workspace.Board.SurfaceGui.Label.Text = result:GetNonChatStringForBroadcastAsync()
end)
"#,
        &[],
        &["ARB-029"],
    );
    expect(
        r#"
local MessagingService = game:GetService("MessagingService")
Shout.OnServerEvent:Connect(function(player, message)
    if typeof(message) ~= "string" then return end
    MessagingService:PublishAsync("Shouts", message)
end)
"#,
        &["ARB-029"],
        &[],
    );
}

#[test]
fn arb030_flags_client_chosen_http_urls() {
    expect(
        r#"
local HttpService = game:GetService("HttpService")
Fetch.OnServerInvoke = function(player, url)
    return HttpService:GetAsync(url)
end
"#,
        &["ARB-030"],
        &[],
    );
    expect(
        r#"
local HttpService = game:GetService("HttpService")
Report.OnServerEvent:Connect(function(player, target)
    HttpService:RequestAsync({ Url = target, Method = "POST" })
end)
"#,
        &["ARB-030"],
        &[],
    );
    expect(
        r#"
local HttpService = game:GetService("HttpService")
local WEBHOOK = "https://example.org/hook"
Report.OnServerEvent:Connect(function(player, reason)
    if typeof(reason) ~= "string" then return end
    HttpService:PostAsync(WEBHOOK, HttpService:JSONEncode({ reason = reason }))
end)
"#,
        &[],
        &["ARB-030"],
    );
}
