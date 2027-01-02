//! Allow-list gates in front of action dispatchers.
//!
//! A dispatcher such as
//!
//! ```lua
//! intent.OnServerEvent:Connect(function(player, action, payload)
//!     if type(action) ~= "string" or not table.find(NetContracts.Intents, action) then
//!         return
//!     end
//!     handlers[action](player, payload)
//! end)
//! ```
//!
//! only runs the actions named in `NetContracts.Intents`. An action registered into
//! `handlers` but missing from that list cannot be reached from a client, so its
//! findings are reported as Info rather than at full severity.
//!
//! The gate is recognised in two shapes, before the dispatch call in the handler's own
//! block: `if <cond> then return end` where `<cond>` (through `or`) contains
//! `not table.find(List, action)` or `not List[action]`; and `if table.find(List, action)
//! then <dispatch> end` (or `List[action] and ...`). The list resolves when it is a
//! table of string literals (or a set `{ Buy = true }`), optionally wrapped in
//! `table.freeze`, bound by a top-level `local` in the script or as a field of a table
//! that a required ModuleScript builds.

use crate::ast_taint::{args_of, callee_text, ident, index_key, string_literal, strip, var_path};
use full_moon::ast::{
    Ast, BinOp, Block, Call, Expression, Field, Index, LastStmt, Prefix, Stmt, Suffix, UnOp, Var,
};

/// The list expression of `table.find(List, k)` or `List[k]`, where `k` is a client
/// parameter, as a dotted path (`NetContracts.Intents`).
fn membership(e: &Expression, client: &[String], table: &str) -> Option<String> {
    match strip(e) {
        Expression::FunctionCall(call) => {
            let suffixes: Vec<&Suffix> = call.suffixes().collect();
            let (Some(Suffix::Call(Call::AnonymousCall(a))), head) = (
                suffixes.last(),
                &suffixes[..suffixes.len().saturating_sub(1)],
            ) else {
                return None;
            };
            if callee_text(call.prefix(), head).as_deref() != Some("table.find") {
                return None;
            }
            let args = args_of(a);
            let [list, key, ..] = args.as_slice() else {
                return None;
            };
            let Expression::Var(Var::Name(k)) = strip(key) else {
                return None;
            };
            if !client.contains(&ident(k)) {
                return None;
            }
            match strip(list) {
                Expression::Var(v) => var_path(v),
                _ => None,
            }
        }
        Expression::Var(Var::Expression(ve)) => {
            let suffixes: Vec<&Suffix> = ve.suffixes().collect();
            let (last, rest) = suffixes.split_last()?;
            let Suffix::Index(Index::Brackets { expression, .. }) = last else {
                return None;
            };
            let Expression::Var(Var::Name(k)) = strip(expression) else {
                return None;
            };
            if !client.contains(&ident(k)) {
                return None;
            }
            let list = callee_text(ve.prefix(), rest)?;
            // `handlers[action]` is the dispatch itself, not a gate.
            (list != table).then_some(list)
        }
        _ => None,
    }
}

/// A `not <membership>` anywhere in an `or` chain: the branch taken when the action
/// is not on the list.
fn rejects(e: &Expression, client: &[String], table: &str) -> Option<String> {
    match strip(e) {
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => membership(expression, client, table),
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::Or(_),
            rhs,
        } => rejects(lhs, client, table).or_else(|| rejects(rhs, client, table)),
        _ => None,
    }
}

/// A `<membership>` anywhere in an `and` chain: the branch taken only for listed actions.
fn requires(e: &Expression, client: &[String], table: &str) -> Option<String> {
    match strip(e) {
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::And(_),
            rhs,
        } => requires(lhs, client, table).or_else(|| requires(rhs, client, table)),
        other => membership(other, client, table),
    }
}

fn returns_early(b: &Block) -> bool {
    b.stmts().next().is_none() && matches!(b.last_stmt(), Some(LastStmt::Return(_)))
}

/// The allow-list that gates the dispatch on `table` in a handler `block` whose client
/// parameters are `client`, if any.
pub(crate) fn allow_gate(block: &Block, client: &[String], table: &str) -> Option<String> {
    for stmt in block.stmts() {
        let Stmt::If(i) = stmt else {
            continue;
        };
        let simple = i.else_if().is_none() && i.else_block().is_none();
        if simple && returns_early(i.block()) {
            if let Some(list) = rejects(i.condition(), client, table) {
                return Some(list);
            }
        }
        if let Some(list) = requires(i.condition(), client, table) {
            return Some(list);
        }
    }
    None
}

/// The names in a list of string literals (`{ "Buy", "Sell" }`) or a set
/// (`{ Buy = true }`), optionally wrapped in `table.freeze(...)`.
fn string_list(e: &Expression) -> Option<Vec<String>> {
    match strip(e) {
        Expression::TableConstructor(t) => {
            let mut out = Vec::new();
            for field in t.fields() {
                match field {
                    Field::NoKey(v) => out.push(string_literal(v)?),
                    Field::NameKey { key, .. } => out.push(ident(key)),
                    Field::ExpressionKey { key, .. } => out.push(string_literal(key)?),
                    _ => return None,
                }
            }
            Some(out)
        }
        Expression::FunctionCall(call) => {
            let suffixes: Vec<&Suffix> = call.suffixes().collect();
            let (Some(Suffix::Call(Call::AnonymousCall(a))), head) = (
                suffixes.last(),
                &suffixes[..suffixes.len().saturating_sub(1)],
            ) else {
                return None;
            };
            if callee_text(call.prefix(), head).as_deref() != Some("table.freeze") {
                return None;
            }
            args_of(a).first().and_then(|inner| string_list(inner))
        }
        _ => None,
    }
}

/// The field `name` of a table constructor.
fn field_in(e: &Expression, name: &str) -> Option<Vec<String>> {
    let inner = match strip(e) {
        Expression::FunctionCall(_) => {
            // `table.freeze({ ... })` around the whole module table.
            return None;
        }
        other => other,
    };
    let Expression::TableConstructor(t) = inner else {
        return None;
    };
    for field in t.fields() {
        if let Field::NameKey { key, value, .. } = field {
            if ident(key) == name {
                return string_list(value);
            }
        }
    }
    None
}

/// Resolves `path` in `ast`. With `module` false, `path` is a top-level local
/// (`ALLOWED`); with `module` true, it is the field chain after the module's name
/// (`Intents` of `NetContracts.Intents`), looked up in the tables the module builds or
/// returns and in `X.Intents = ...` assignments.
fn resolve_in(ast: &Ast, path: &[&str], module: bool) -> Option<Vec<String>> {
    let block = ast.nodes();
    let [first, ..] = path else {
        return None;
    };
    if path.len() != 1 {
        return None;
    }
    for stmt in block.stmts() {
        match stmt {
            Stmt::LocalAssignment(la) => {
                for (n, e) in la.names().iter().zip(la.expressions().iter()) {
                    if !module && ident(n) == *first {
                        return string_list(e);
                    }
                    if module {
                        if let Some(list) = field_in(e, first) {
                            return Some(list);
                        }
                    }
                }
            }
            Stmt::Assignment(a) if module => {
                for (v, e) in a.variables().iter().zip(a.expressions().iter()) {
                    if let Var::Expression(ve) = v {
                        let last = ve.suffixes().last().and_then(index_key);
                        if matches!(ve.prefix(), Prefix::Name(_)) && last.as_deref() == Some(first)
                        {
                            return string_list(e);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if module {
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            if let Some(e) = r.returns().iter().next() {
                if let Some(list) = field_in(e, first) {
                    return Some(list);
                }
            }
        }
    }
    None
}

/// The entries of the allow-list `list` (`ALLOWED` or `NetContracts.Intents`) seen from
/// the script `src`. `module_of` maps a local name bound to `require(...)` in `src` to
/// the required module's source. `None` when the list does not resolve to literals.
pub(crate) fn resolve_list(
    src: &str,
    list: &str,
    module_of: &dyn Fn(&str) -> Option<String>,
) -> Option<Vec<String>> {
    let segs: Vec<&str> = list.split('.').collect();
    match segs.as_slice() {
        [name] => crate::parse_guard::with_parsed_ast(src, |ast| resolve_in(ast, &[name], false))?,
        [module, rest @ ..] => {
            let source = module_of(module)?;
            crate::parse_guard::with_parsed_ast(&source, |ast| resolve_in(ast, rest, true))?
        }
        [] => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(src: &str) -> Option<String> {
        crate::parse_guard::with_parsed_ast(src, |ast| {
            let Some(Stmt::FunctionDeclaration(f)) = ast.nodes().stmts().next() else {
                return None;
            };
            allow_gate(f.body().block(), &["action".into()], "handlers")
        })
        .flatten()
    }

    #[test]
    fn finds_rejecting_and_requiring_gates() {
        assert_eq!(
            gate("function h(p, action)\n if type(action) ~= 'string' or not table.find(Net.Intents, action) then return end\n handlers[action](p)\nend"),
            Some("Net.Intents".into())
        );
        assert_eq!(
            gate("function h(p, action)\n if not ALLOWED[action] then return end\n handlers[action](p)\nend"),
            Some("ALLOWED".into())
        );
        assert_eq!(
            gate("function h(p, action)\n if table.find(ALLOWED, action) then handlers[action](p) end\nend"),
            Some("ALLOWED".into())
        );
        // The dispatch table's own lookup is not a gate, and a check that does not
        // return is not one either.
        assert_eq!(
            gate("function h(p, action)\n if not handlers[action] then return end\n handlers[action](p)\nend"),
            None
        );
        assert_eq!(
            gate("function h(p, action)\n if not table.find(ALLOWED, action) then warn('x') end\n handlers[action](p)\nend"),
            None
        );
    }

    #[test]
    fn resolves_local_and_module_lists() {
        let none = |_: &str| None;
        assert_eq!(
            resolve_list(
                "local ALLOWED = table.freeze({ 'Buy', 'Sell' })\n",
                "ALLOWED",
                &none
            ),
            Some(vec!["Buy".into(), "Sell".into()])
        );
        assert_eq!(
            resolve_list("local ALLOWED = { Buy = true }\n", "ALLOWED", &none),
            Some(vec!["Buy".into()])
        );
        let module = |name: &str| {
            (name == "Net").then(|| {
                "local Net = { Intents = table.freeze({ 'A', 'B' }) }\nreturn Net\n".to_string()
            })
        };
        assert_eq!(
            resolve_list("", "Net.Intents", &module),
            Some(vec!["A".into(), "B".into()])
        );
        let assigned = |_: &str| Some("local M = {}\nM.Intents = { 'C' }\nreturn M\n".to_string());
        assert_eq!(
            resolve_list("", "M.Intents", &assigned),
            Some(vec!["C".into()])
        );
        // A list built at run time does not resolve.
        assert_eq!(
            resolve_list("local ALLOWED = build()\n", "ALLOWED", &none),
            None
        );
    }
}
