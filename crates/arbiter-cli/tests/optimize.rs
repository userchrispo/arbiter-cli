use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn run(root: &Path, args: &[&str], code: i32) -> String {
    let result = Command::new(env!("CARGO_BIN_EXE_arbiter"))
        .current_dir(root)
        .arg("optimize")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{args:?} {result:?}");
    if code == 2 {
        assert!(result.stdout.is_empty());
        return String::from_utf8(result.stderr).unwrap();
    }
    String::from_utf8(result.stdout).unwrap()
}

fn report(root: &Path, path: &str) -> Value {
    serde_json::from_str(&run(root, &[path, "--format", "json", "--limit", "100"], 0)).unwrap()
}

const HOT: &str = r#"local r = game:GetService("RunService")
local storage = game:GetService("DataStoreService")
local store = storage:GetDataStore("private_marker")
r.Heartbeat:Connect(function()
    pcall(function() store:UpdateAsync(key, commit) end)
    handler.Activated:Connect(update)
    remote:FireAllClients(payload)
    for _, item in workspace:GetDescendants() do
        workspace:Raycast(item.Position, direction)
        task.spawn(process, item)
    end
    local marker = Instance.new("Frame")
    local data = store:GetAsync(key)
end)
"#;

#[test]
fn reports_all_operations_without_writing_sources_or_leaking_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("script.luau"), HOT).unwrap();
    let data = report(root, "script.luau");
    let findings = data["findings"].as_array().unwrap();
    assert_eq!(data["groups"], 8);
    assert_eq!(findings.len(), 8);
    assert_eq!(findings[0]["id"], "PERF-001");
    for (i, operation) in [
        "UpdateAsync",
        "Connect",
        "FireAllClients",
        "GetDescendants",
        "Raycast",
        "Instance.new",
        "task.spawn",
        "GetAsync",
    ]
    .iter()
    .enumerate()
    {
        let f = findings
            .iter()
            .find(|f| f["id"] == format!("PERF-{:03}", i + 1))
            .unwrap();
        assert_eq!(f["operation"], *operation);
        assert_eq!(f["callback"], "Heartbeat");
        assert_eq!(f["path"], "script.luau");
        assert_eq!(f["in_loop"], matches!(*operation, "Raycast" | "task.spawn"));
        assert_eq!(f["sites"], 1);
        for field in [
            "kind",
            "confidence",
            "explanation",
            "cost",
            "remediation",
            "risk",
            "benefit",
            "verify",
        ] {
            assert!(!f[field].as_str().unwrap().is_empty());
        }
    }
    let text = run(root, &["."], 0);
    assert!(text.contains("8 groups · 3 omitted"));
    assert!(text.contains("script.luau:5:28"));
    assert!(!text.contains("private_marker"));
    assert!(!data.to_string().contains("private_marker"));
    assert_eq!(fs::read_to_string(root.join("script.luau")).unwrap(), HOT);
    assert_eq!(fs::read_dir(root).unwrap().count(), 1);
}

#[test]
fn excludes_other_signals_types_nested_functions_and_shadowed_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let snippets = [
        r#"-- game.RunService.Heartbeat:Connect(function() workspace:GetDescendants() end)
           local s = "RunService.PreRender:Connect(function() Instance.new('Frame') end)"
           workspace:GetDescendants()
           other.Heartbeat:Connect(function() remote:FireServer() end)"#,
        r#"local r = game:GetService("RunService")
           r = service
           r.Heartbeat:Connect(function() remote:FireServer() end)"#,
        r#"local r = game.RunService
           local function bind(r) r.Heartbeat:Connect(function() Instance.new("Frame") end) end"#,
        r#"local game = fake
           game:GetService("RunService").PreRender:Connect(function() workspace:GetDescendants() end)"#,
        r#"local Instance, task = custom, worker
           game.RunService.PreRender:Connect(function()
               local conn = event:Connect(function() workspace:GetDescendants() end)
               local function later() remote:FireServer() end
               local s: typeof(workspace:GetDescendants()) = {}
               if false then remote:FireServer() end
               for _ = 1, 10 do task.spawn(work) end
               Instance.new("Frame")
               other:SetAsync(key, value)
               workspace:Raycast(pos, direction)
           end)"#,
        r#"local s = game:GetService("DataStoreService"):GetDataStore("k")
           local pcall = enqueue
           game.RunService.PreRender:Connect(function()
               pcall(function() s:SetAsync(key, value) end)
           end)"#,
        r#"for _, v in items do
               game.RunService.Heartbeat:Connect(function() task.spawn(work, v) end)
           end"#,
    ];
    for s in snippets {
        fs::write(root.join("a.lua"), s).unwrap();
        let data = report(root, ".");
        assert_eq!(data["parsed"], 1);
        assert_eq!(data["groups"], 0, "{s}: {data}");
    }
}

#[test]
fn ranks_render_loops_above_guarded_paths_and_groups_repeated_sites() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let code = r#"local r = game.RunService
r.PostSimulation:ConnectParallel(function()
    if dirty then remote:FireClient(player, state) end
    workspace:GetDescendants()
end)
r:BindToRenderStep("demo", 1, function()
    while active do workspace:GetDescendants() end
end)"#;
    fs::write(root.join("z.lua"), code).unwrap();
    fs::write(root.join("a.lua"), code).unwrap();
    let data = report(root, ".");
    assert_eq!(data["groups"], 4);
    let first = &data["findings"][0];
    assert_eq!(first["sites"], 2);
    assert_eq!(first["callback"], "BindToRenderStep");
    assert_eq!(first["line"], 7);
    assert_eq!(first["path"], "a.lua");
    assert_eq!(first["kind"], "high_confidence_static");
    assert_eq!(first["in_loop"], true);
    assert_eq!(data["findings"][2]["conditional"], true);
    assert_eq!(data["findings"][2]["kind"], "potential");
    let text = run(root, &[".", "--limit", "1"], 0);
    assert!(text.contains("4 groups · 3 omitted"));
    assert!(text.contains("2 call sites"));
    assert!(!text.contains("z.lua"));
    assert!(run(root, &["."], 0).contains("Conditional path"));
}

#[test]
fn reports_incomplete_input_and_limits_instead_of_a_clean_review() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(run(root, &["."], 2).contains("No scripts"));
    for limit in ["0", "101"] {
        run(root, &[".", "--limit", limit], 2);
    }
    let file = root.join("broken.luau");
    fs::write(&file, "game.RunService.Heartbeat:Connect(function(").unwrap();
    assert!(run(root, &[".", "--format", "json"], 2).contains("broken.luau:"));
    fs::write(
        &file,
        format!("-- RunService Connect\n{}", " ".repeat(1 << 20)),
    )
    .unwrap();
    assert!(run(root, &["."], 2).contains("1 MiB"));
    fs::write(&file, format!("-- unrelated\n{}", " ".repeat(1 << 20))).unwrap();
    assert_eq!(report(root, ".")["parsed"], 0);
}

#[test]
fn parser_bounds_handle_recursive_syntax_in_the_cli_process() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (n, code) in [(128, 0), (129, 2), (1024, 2)] {
        for body in [
            format!("{}{}", "do ".repeat(n), "end ".repeat(n)),
            format!("local v = {}1{}", "f(".repeat(n), ")".repeat(n)),
            format!("local v = {}1", "if ready then 0 else ".repeat(n)),
        ] {
            fs::write(root.join("x.lua"), format!("-- RunService Connect\n{body}")).unwrap();
            run(root, &["."], code);
        }
    }
    for (n, code) in [(1024, 0), (1025, 2)] {
        fs::write(
            root.join("x.lua"),
            format!("-- RunService Connect\nlocal v = {}1", "1+".repeat(n)),
        )
        .unwrap();
        run(root, &["."], code);
    }
}

#[test]
fn flat_calls_release_their_delimiter_budget_but_chains_and_bad_input_still_fail() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join("flat.luau");
    let calls = "draw({palette[1], true, false, nil})\n".repeat(1500);
    let interpolation = "local x = `nested {render({ inner = `value {f()[1]}` })}`";
    let chain = "()[1]".repeat(5_000);
    fs::write(
        &file,
        format!("{calls}{interpolation}\nlocal z = f{chain}\n{HOT}"),
    )
    .unwrap();
    let result = report(root, ".");
    assert_eq!(result["parsed"], 1);
    assert_eq!(result["groups"], 8);

    for body in [
        format!("local x = {}1", "f() +\n".repeat(1025)),
        format!("local x = {}1{}", "f({".repeat(65), "})".repeat(65)),
        "draw(true)\n".repeat(17000),
        "draw({])".into(),
    ] {
        fs::write(&file, format!("-- RunService Connect\n{body}")).unwrap();
        assert!(run(root, &[".", "--format", "json"], 2).contains("flat.luau:"));
    }
}

#[test]
fn sibling_declarations_release_syntax_without_resetting_nesting_or_operator_chains() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join("helpers.luau");
    let helpers =
        "local function helper(x) if x then return x else return nil end end\n".repeat(300);
    fs::write(&file, format!("{helpers}{HOT}")).unwrap();
    assert_eq!(report(root, ".")["groups"], 8);
    for body in [
        format!(
            "{}return true {}",
            "local function f() ".repeat(129),
            "end ".repeat(129)
        ),
        format!(
            "local v = {}1 local w = {}1",
            "1+".repeat(512),
            "1+".repeat(513)
        ),
        format!(
            "{}local v = {}1 {}",
            "do local x = 1 ".repeat(128),
            "not ".repeat(897),
            "end ".repeat(128)
        ),
        format!(
            "local x = {}{}1",
            "if v then 0 else ".repeat(128),
            "1+".repeat(641)
        ),
        format!(
            "local x = if v then 0 {}else 0",
            "elseif local v = f then 0 ".repeat(511)
        ),
    ] {
        fs::write(&file, format!("-- RunService Connect\n{body}")).unwrap();
        assert!(run(root, &[".", "--format", "json"], 2).contains("complexity limit"));
    }
    fs::write(&file, format!("{helpers}{HOT}if true then")).unwrap();
    assert!(run(root, &[".", "--format", "json"], 2).contains("invalid or unsupported"));
}

#[test]
fn sibling_functions_share_a_depth_budget_but_nested_expressions_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join("bundle.lua");
    let child = format!("(function() return {}1 end)(),\n", "1+".repeat(200));
    let bundle = format!("local rules = {{{}}}\n{HOT}", child.repeat(8));
    fs::write(&file, &bundle).unwrap();
    assert_eq!(report(root, ".")["groups"], 8);

    // Both a prefix and a suffix can add to the same child's depth.
    for expr in [
        format!("{}({}1)", "not ".repeat(512), "not ".repeat(512)),
        format!("({}1){}", "1+".repeat(512), "+1".repeat(512)),
        format!("f({}1, {}1)", "1+".repeat(512), "1+".repeat(512)),
        format!("{}f({{x = a[{}1]}})", "not ".repeat(511), "1+".repeat(511)),
        format!(
            "{}({}1){}",
            "1^".repeat(350),
            "1^".repeat(350),
            "^1".repeat(324)
        ),
    ] {
        fs::write(&file, format!("-- RunService Connect\nlocal x = {expr}")).unwrap();
        assert!(run(root, &[".", "--format", "json"], 2).contains("complexity limit"));
    }
    for tail in ["local x = f(", "local x = ([)]", "local x = (1+)"] {
        fs::write(&file, format!("{bundle}\n{tail}")).unwrap();
        assert!(run(root, &[".", "--format", "json"], 2).contains("bundle.lua:"));
    }
}

#[test]
fn git_scope_only_analyzes_the_edited_script() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("a.lua"), HOT).unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["add", "."],
        vec![
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ],
    ] {
        assert!(Command::new("git")
            .current_dir(root)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    let args = [".", "--diff", "HEAD", "--format", "json"];
    let empty: Value = serde_json::from_str(&run(root, &args, 0)).unwrap();
    assert_eq!(empty["checked"], 0);
    fs::write(root.join("b.lua"), HOT).unwrap();
    let edited: Value = serde_json::from_str(&run(root, &args, 0)).unwrap();
    assert_eq!(edited["checked"], 1);
    assert_eq!(edited["findings"][0]["path"], "b.lua");
    assert_eq!(edited["scope"], "changed files");
}

#[test]
fn saved_model_reports_instance_paths_and_skips_disabled_scripts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("model.rbxmx"),
        format!(
            r#"<roblox version="4">
      <Item class="Script" referent="1"><Properties>
        <string name="Name">Active</string>
        <ProtectedString name="Source"><![CDATA[{HOT}]]></ProtectedString>
      </Properties></Item>
      <Item class="Script" referent="2"><Properties>
        <bool name="Disabled">true</bool>
        <ProtectedString name="Source">game.RunService.Heartbeat:Connect(</ProtectedString>
      </Properties></Item>
    </roblox>"#
        ),
    )
    .unwrap();
    let data = report(root, "model.rbxmx");
    assert_eq!(data["checked"], 1);
    assert_eq!(data["disabled"], 1);
    assert_eq!(data["findings"][0]["path"], "Active");
}

#[test]
fn excludes_literal_dead_paths_and_marks_conditional_expressions() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("branches.luau"), r#"
game.RunService.Heartbeat:Connect(function()
    while (false) do workspace:GetDescendants() end
    local a = false and workspace:GetDescendants()
    local b = true or workspace:GetDescendants()
    local c = if nil then workspace:GetDescendants() elseif true then 1 else workspace:GetDescendants()
    if true then print(1) elseif workspace:GetDescendants() then print(2) else workspace:GetDescendants() end
    local d = dirty and workspace:GetDescendants()
    local e = if ready then Instance.new("Part") else nil
end)"#).unwrap();
    let data = report(root, ".");
    assert_eq!(data["groups"], 2);
    for row in data["findings"].as_array().unwrap() {
        assert_eq!(row["sites"], 1);
        assert_eq!(row["conditional"], true);
        assert_eq!(row["kind"], "potential");
    }
    assert!(!run(root, &["missing\u{1b}[31m.luau"], 2).contains('\u{1b}'));
}
