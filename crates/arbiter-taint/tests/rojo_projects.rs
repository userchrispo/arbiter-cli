//! Rojo folder scans see the same game a place built from the project does.

use arbiter_dom::ProjectGraph;
use arbiter_taint::scan_project;
use std::fs;
use std::path::{Path, PathBuf};

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn project(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("arbiter_rojo_scan_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    write(
        &root,
        "default.project.json",
        r#"{"name":"Game","tree":{"$className":"DataModel",
          "ReplicatedStorage":{"$className":"ReplicatedStorage","Shared":{"$path":"src/shared"}},
          "ServerScriptService":{"$className":"ServerScriptService","Server":{"$path":"src/server"}},
          "StarterPlayer":{"$className":"StarterPlayer","StarterPlayerScripts":{
            "$className":"StarterPlayerScripts","Client":{"$path":"src/client"}}}}}"#,
    );
    // The handler lives in a server ModuleScript that shares its name with a shared one.
    write(
        &root,
        "src/server/init.server.luau",
        r#"local Shop = require(script.Shop)
local Buy = game:GetService("ReplicatedStorage"):WaitForChild("Buy")
Buy.OnServerEvent:Connect(function(player, qty)
    Shop.buy(player, qty)
end)
"#,
    );
    write(
        &root,
        "src/server/Shop.luau",
        r#"local Shop = {}
function Shop.buy(player, qty)
    if typeof(qty) ~= "number" or qty <= 0 then return end
    local cost = 10 * qty
    player.leaderstats.Coins.Value -= cost
end
return Shop
"#,
    );
    write(&root, "src/shared/Shop.luau", "return {}\n");
    write(
        &root,
        "src/client/core/PromptUi.luau",
        "local p = workspace.Stall.ProximityPrompt\np.Triggered:Connect(function(plr) print(plr) end)\nreturn {}\n",
    );
    write(
        &root,
        "src/client/init.client.luau",
        "require(script.core.PromptUi)\n",
    );
    // Outside the project tree: never scanned.
    write(
        &root,
        "tools/probe.server.luau",
        "game.ReplicatedStorage.X.OnServerEvent:Connect(function(p, q) p.leaderstats.Coins.Value += q end)\n",
    );
    root
}

#[test]
fn rojo_scan_follows_requires_by_instance_path_and_skips_client_and_unmapped_code() {
    let root = project("scan");
    let graph = ProjectGraph::load(&root).unwrap();
    let report = scan_project(&graph);
    let arb001: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ARB-001")
        .collect();
    assert_eq!(arb001.len(), 1, "{:#?}", report.findings);
    // Reported at the handler's call into the module (the folder is the init script).
    assert_eq!(arb001[0].roblox_path, "ServerScriptService/Server");
    assert!(arb001[0]
        .disk_path
        .as_deref()
        .is_some_and(|p| p.ends_with("init.server.luau")));
    assert!(
        report
            .findings
            .iter()
            .all(|f| !f.roblox_path.contains("probe")),
        "tools/ is not part of the project"
    );
    let names: Vec<&str> = report.remotes.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["Buy"],
        "client prompt listeners are not server surfaces"
    );
    let _ = fs::remove_dir_all(&root);
}
