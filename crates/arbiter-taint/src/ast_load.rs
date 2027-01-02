//! ARB-033: default data used after a failed DataStore load, in a script that saves.
//!
//! ```lua
//! local ok, data = pcall(function() return store:GetAsync(key) end)
//! if not ok or data == nil then
//!     data = table.clone(DEFAULT)   -- also taken when the load failed
//! end
//! sessions[player] = data           -- and saved on PlayerRemoving
//! ```
//!
//! When `GetAsync` fails (an outage, a throttle), the player plays on default data and
//! the next save writes those defaults over their real progress. The load is fine when
//! the code stops on failure: it returns, errors, kicks, breaks out of a retry loop, or
//! sets a flag (`loaded = false`, `data.LoadFailed = true`) before using defaults.
//!
//! Found per block: a `local ok, value = pcall(...)` (or `xpcall`) whose call reads a
//! DataStore (`GetAsync`, `UpdateAsync`, `GetVersionAsync`), followed in the same block
//! by a default assignment (a table constructor, `value or {...}`, or a call whose name
//! says default, template, new, copy or clone) and by no failure exit. A load inside a
//! `while` / `repeat` loop is taken as retried and left alone.

use crate::ast_taint::{ident, strip, words};
use crate::parse_guard::with_parsed_ast;
use full_moon::ast::{
    Ast, BinOp, Block, Call, Expression, FunctionCall, LastStmt, Prefix, Stmt, Suffix, UnOp, Var,
};
use full_moon::node::Node;
use full_moon::visitors::Visitor;

const LOAD_METHODS: [&str; 3] = ["GetAsync", "UpdateAsync", "GetVersionAsync"];

fn line_of(node: &impl Node) -> usize {
    node.start_position().map(|p| p.line()).unwrap_or(0)
}

/// `pcall(...)` / `xpcall(...)` whose source text reads a DataStore.
fn is_pcall_load(e: &Expression) -> bool {
    let Expression::FunctionCall(call) = strip(e) else {
        return false;
    };
    let Prefix::Name(n) = call.prefix() else {
        return false;
    };
    if !matches!(ident(n).as_str(), "pcall" | "xpcall") {
        return false;
    }
    let text = call.to_string();
    LOAD_METHODS.iter().any(|m| text.contains(m))
}

/// Whether `e` tests the pcall status `ok` for failure (`not ok`, `ok == false`,
/// `not ok or ...`).
fn tests_failure(e: &Expression, ok: &str) -> bool {
    match strip(e) {
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => matches!(strip(expression), Expression::Var(Var::Name(n)) if ident(n) == ok),
        Expression::BinaryOperator { lhs, binop, rhs } => match binop {
            BinOp::Or(_) => tests_failure(lhs, ok) || tests_failure(rhs, ok),
            BinOp::TwoEqual(_) => {
                let is_ok = |x: &Expression| matches!(strip(x), Expression::Var(Var::Name(n)) if ident(n) == ok);
                let is_false = |x: &Expression| matches!(strip(x), Expression::Symbol(t) if t.token().to_string() == "false");
                (is_ok(lhs) && is_false(rhs)) || (is_false(lhs) && is_ok(rhs))
            }
            _ => false,
        },
        _ => false,
    }
}

/// Whether `e` tests the pcall status for success (`ok`, `ok and data`).
fn tests_success(e: &Expression, ok: &str) -> bool {
    match strip(e) {
        Expression::Var(Var::Name(n)) => ident(n) == ok,
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::And(_),
            rhs,
        } => tests_success(lhs, ok) || tests_success(rhs, ok),
        _ => false,
    }
}

/// A call whose name says it stops the load: `error`, `player:Kick`, `assert`.
fn stops(call: &FunctionCall) -> bool {
    let text = call.to_string();
    let head = text.split('(').next().unwrap_or("").trim();
    head == "error" || head.ends_with(":Kick") || head.ends_with(".Kick") || head == "assert"
}

/// Whether `block` leaves the load on failure: a return, break or error, a kick, or a
/// flag set to a boolean literal (the session is marked as not loaded).
fn exits(block: &Block) -> bool {
    if matches!(
        block.last_stmt(),
        Some(LastStmt::Return(_)) | Some(LastStmt::Break(_))
    ) {
        return true;
    }
    block.stmts().any(|s| match s {
        Stmt::FunctionCall(c) => stops(c),
        Stmt::Assignment(a) => a.expressions().iter().any(|e| {
            matches!(strip(e), Expression::Symbol(t) if matches!(t.token().to_string().as_str(), "true" | "false"))
        }),
        Stmt::If(i) => {
            exits(i.block())
                || i.else_if().into_iter().flatten().any(|e| exits(e.block()))
                || i.else_block().is_some_and(exits)
        }
        Stmt::Do(d) => exits(d.block()),
        _ => false,
    })
}

/// Whether `e` builds default data: a table constructor, `x or {...}`, or a call named
/// like a default (`table.clone(DEFAULT)`, `Template.new()`, `deepCopy(defaults)`).
fn is_default(e: &Expression) -> bool {
    match strip(e) {
        Expression::TableConstructor(_) => true,
        Expression::BinaryOperator {
            binop: BinOp::Or(_),
            rhs,
            ..
        } => is_default(rhs),
        Expression::Var(Var::Name(n)) => default_word(&ident(n)),
        Expression::Var(v) => default_word(&v.to_string()),
        Expression::FunctionCall(call) => {
            let text = call.to_string();
            let head = text.split('(').next().unwrap_or("");
            default_word(head)
                || call.suffixes().any(|s| match s {
                    Suffix::Call(Call::AnonymousCall(a)) => a.to_string().split(',').any(|arg| {
                        default_word(
                            arg.trim_matches(|c: char| c == '(' || c == ')' || c.is_whitespace()),
                        )
                    }),
                    _ => false,
                })
        }
        _ => false,
    }
}

fn default_word(text: &str) -> bool {
    text.split(['.', ':']).flat_map(words).any(|w| {
        matches!(
            w.as_str(),
            "default" | "defaults" | "template" | "new" | "copy" | "clone" | "blank" | "fresh"
        )
    })
}

/// Lines of statements in `block` that assign default data.
fn default_assignments(block: &Block, out: &mut Vec<usize>) {
    default_in(block.stmts(), out);
}

fn default_in<'s>(stmts: impl Iterator<Item = &'s Stmt>, out: &mut Vec<usize>) {
    for s in stmts {
        match s {
            Stmt::LocalAssignment(la) => {
                if la.expressions().iter().any(is_default) {
                    out.push(line_of(la));
                }
            }
            Stmt::Assignment(a) => {
                if a.expressions().iter().any(is_default) {
                    out.push(line_of(a));
                }
            }
            Stmt::If(i) => {
                default_assignments(i.block(), out);
                for e in i.else_if().into_iter().flatten() {
                    default_assignments(e.block(), out);
                }
                if let Some(b) = i.else_block() {
                    default_assignments(b, out);
                }
            }
            Stmt::Do(d) => default_assignments(d.block(), out),
            _ => {}
        }
    }
}

#[derive(Default)]
struct Loads {
    lines: Vec<usize>,
    loop_depth: usize,
}

impl Loads {
    fn block(&mut self, block: &Block) {
        let stmts: Vec<&Stmt> = block.stmts().collect();
        for (i, stmt) in stmts.iter().enumerate() {
            let Stmt::LocalAssignment(la) = stmt else {
                continue;
            };
            let names: Vec<String> = la.names().iter().map(ident).collect();
            let (Some(ok), Some(first)) = (names.first(), la.expressions().iter().next()) else {
                continue;
            };
            if names.len() < 2 || !is_pcall_load(first) || self.loop_depth > 0 {
                continue;
            }
            let rest = &stmts[i + 1..];
            let mut exit =
                matches!(block.last_stmt(), Some(LastStmt::Return(_))) && rest.is_empty();
            let mut defaults = Vec::new();
            for s in rest {
                match s {
                    Stmt::If(ifs) => {
                        if tests_failure(ifs.condition(), ok) && exits(ifs.block()) {
                            exit = true;
                        }
                        if tests_success(ifs.condition(), ok) && ifs.else_block().is_some_and(exits)
                        {
                            exit = true;
                        }
                    }
                    Stmt::FunctionCall(c) if stops(c) && c.to_string().contains(ok.as_str()) => {
                        exit = true;
                    }
                    _ => {}
                }
            }
            if exit {
                continue;
            }
            default_in(rest.iter().copied(), &mut defaults);
            if !defaults.is_empty() {
                self.lines.push(line_of(la));
            }
        }
    }
}

impl Visitor for Loads {
    fn visit_block(&mut self, block: &Block) {
        self.block(block);
    }
    fn visit_while(&mut self, _: &full_moon::ast::While) {
        self.loop_depth += 1;
    }
    fn visit_while_end(&mut self, _: &full_moon::ast::While) {
        self.loop_depth -= 1;
    }
    fn visit_repeat(&mut self, _: &full_moon::ast::Repeat) {
        self.loop_depth += 1;
    }
    fn visit_repeat_end(&mut self, _: &full_moon::ast::Repeat) {
        self.loop_depth -= 1;
    }
}

fn saves(ast: &Ast) -> bool {
    let text = ast.nodes().to_string();
    ["SetAsync", "UpdateAsync", ":Save(", ".Save(", "SaveAsync"]
        .iter()
        .any(|t| text.contains(t))
}

/// Lines of DataStore loads in `src` that fall back to default data on failure, when
/// the script also saves. Empty when `src` does not parse.
pub(crate) fn failed_load_defaults(src: &str) -> Vec<usize> {
    if !LOAD_METHODS.iter().any(|m| src.contains(m)) {
        return Vec::new();
    }
    with_parsed_ast(src, |ast| {
        if !saves(ast) {
            return Vec::new();
        }
        let mut loads = Loads::default();
        loads.visit_ast(ast);
        loads.lines.sort_unstable();
        loads.lines.dedup();
        loads.lines
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::failed_load_defaults;

    const SAVE: &str =
        "Players.PlayerRemoving:Connect(function(p) store:SetAsync(p.UserId, sessions[p]) end)\n";

    fn load(body: &str) -> Vec<usize> {
        failed_load_defaults(&format!(
            "local sessions = {{}}\nlocal DEFAULT = {{ Coins = 0 }}\nPlayers.PlayerAdded:Connect(function(p)\n{body}\nend)\n{SAVE}"
        ))
    }

    #[test]
    fn defaults_after_a_failed_load_are_flagged() {
        let both = "local ok, data = pcall(function() return store:GetAsync(p.UserId) end)\nif not ok or data == nil then\ndata = table.clone(DEFAULT)\nend\nsessions[p] = data";
        assert_eq!(load(both), vec![4]);
        let or_default = "local ok, data = pcall(store.GetAsync, store, p.UserId)\nsessions[p] = data or { Coins = 0 }";
        assert_eq!(load(or_default), vec![4]);
        let success_only = "local ok, data = pcall(function() return store:GetAsync(p.UserId) end)\nif ok and data then sessions[p] = data else sessions[p] = table.clone(DEFAULT) end";
        assert_eq!(load(success_only), vec![4]);
    }

    #[test]
    fn a_load_that_stops_on_failure_is_fine() {
        for exit in [
            "if not ok then p:Kick(\"Data failed to load\") return end",
            "if not ok then return end",
            "if not ok then error(data) end",
            "if not ok then loaded[p] = false end",
            "assert(ok, data)",
        ] {
            let body = format!("local ok, data = pcall(function() return store:GetAsync(p.UserId) end)\n{exit}\nsessions[p] = data or table.clone(DEFAULT)");
            assert!(load(&body).is_empty(), "{exit}");
        }
        let success_else_exit = "local ok, data = pcall(function() return store:GetAsync(p.UserId) end)\nif ok then sessions[p] = data or table.clone(DEFAULT) else p:Kick() end";
        assert!(load(success_else_exit).is_empty());
        // A retry loop handles the failure on its own terms.
        let retry = "local data\nfor i = 1, 1 do end\nrepeat\nlocal ok, d = pcall(function() return store:GetAsync(p.UserId) end)\nif ok then data = d or {} end\nuntil ok";
        assert!(load(retry).is_empty());
        // Without a save, defaults overwrite nothing.
        let no_save = "local ok, data = pcall(function() return store:GetAsync(1) end)\nlocal shown = data or {}\n";
        assert!(failed_load_defaults(no_save).is_empty());
    }
}
