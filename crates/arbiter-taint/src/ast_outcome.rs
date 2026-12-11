//! ARB-019: client-authoritative outcomes.
//!
//! A handler that lets the client report the *result* of a skill check (a timing
//! cursor, ring hits, a score, an accuracy) and turns that number into a reward tier,
//! multiplier or luck roll trusts the client with the outcome. Clamping, flooring and
//! NaN checks keep the number in range, but the client still picks the best value in
//! that range every time (`cursor01 = 1` is always "Perfect").
//!
//! For each handler this module marks client values whose name reads like an outcome
//! (`cursor01`, `payload.hits`, `data.score`) and follows them through locals,
//! arithmetic, clamps and other calls (the result of a call with an outcome argument is
//! an outcome), `if` branches that test one, and calls into same-script functions. It
//! reports the first point where one reaches a reward: an economy or roll/luck/reward
//! call, a currency or luck write, or any of those inside a branch an outcome selects.
//! A value the server computes itself is never marked, so a server-side recompute
//! clears the finding.

use crate::ast_taint::{
    args_of, callee_text, ident, index_key, is_currency_target, is_economy_call, last_segment,
    line_of, string_literal, strip, var_path, words, HandlerView, IndexView,
};
use full_moon::ast::{
    Block, Call, Expression, Field, FunctionBody, LastStmt, Parameter, Prefix, Stmt, Suffix, Var,
};
use std::collections::{HashMap, HashSet};

const MAX_CALL_DEPTH: usize = 3;
const STATEMENT_BUDGET: usize = 50_000;

/// Words that name a client-reported result rather than a client choice.
const OUTCOME_WORDS: [&str; 24] = [
    "cursor",
    "timing",
    "score",
    "hit",
    "hits",
    "accuracy",
    "combo",
    "grade",
    "result",
    "perfect",
    "streak",
    "kills",
    "damage",
    "precision",
    "reaction",
    "rating",
    "stars",
    "rank",
    "multiplier",
    "mult",
    "luck",
    "outcome",
    "success",
    "elapsed",
];

/// Call names that turn a value into a reward.
const REWARD_WORDS: [&str; 9] = [
    "roll", "reward", "grant", "award", "payout", "bonus", "luck", "prize", "loot",
];

fn is_outcome_name(name: &str) -> bool {
    words(name).iter().any(|w| {
        let w = w.trim_end_matches(|c: char| c.is_ascii_digit());
        OUTCOME_WORDS.contains(&w)
    })
}

fn is_reward_call(name: &str) -> bool {
    let last = last_segment(name);
    is_economy_call(last)
        || words(last)
            .iter()
            .any(|w| REWARD_WORDS.contains(&w.as_str()))
}

fn is_reward_target(path: &str) -> bool {
    let last = last_segment(path);
    is_currency_target(last)
        || words(last).iter().any(|w| {
            matches!(
                w.as_str(),
                "luck" | "reward" | "bonus" | "multiplier" | "mult"
            )
        })
}

/// The first reward a client-reported outcome reaches in this handler: its line and the
/// client value (`cursor01`, `payload.hits`).
pub(crate) fn client_outcome(
    view: &IndexView<'_>,
    handler: &HandlerView<'_>,
) -> Result<Option<(usize, String)>, ()> {
    let Some(body) = handler.body else {
        return Ok(None);
    };
    let mut flow = Flow {
        view,
        depth: 0,
        site_line: None,
        stack: Vec::new(),
        budget: STATEMENT_BUDGET,
        hit: None,
        context: Vec::new(),
    };
    let mut frame = Frame::default();
    frame.client.extend(handler.client_params.iter().cloned());
    for p in &handler.client_params {
        if is_outcome_name(p) {
            frame.tainted.insert(p.clone(), p.clone());
        }
    }
    flow.stack.push(body as *const _);
    flow.block(body.block(), &mut frame);
    if flow.budget == 0 {
        return Err(());
    }
    Ok(flow.hit)
}

#[derive(Default, Clone)]
struct Frame {
    /// Paths holding a client-reported outcome, with the client value they came from.
    tainted: HashMap<String, String>,
    /// Names bound to client data (parameters and their aliases).
    client: HashSet<String>,
}

struct Flow<'a, 'v> {
    view: &'v IndexView<'a>,
    depth: usize,
    site_line: Option<usize>,
    stack: Vec<*const FunctionBody>,
    budget: usize,
    hit: Option<(usize, String)>,
    /// Outcomes tested by the enclosing `if` conditions.
    context: Vec<String>,
}

impl<'a, 'v> Flow<'a, 'v> {
    fn report(&mut self, line: usize, label: String) {
        if self.hit.is_none() {
            self.hit = Some((self.site_line.unwrap_or(line), label));
        }
    }

    /// The outcome a reward at this point depends on: a value passed to it, or the
    /// condition of an enclosing branch.
    fn dependency(&self, value: Option<String>) -> Option<String> {
        value.or_else(|| self.context.last().cloned())
    }

    fn block(&mut self, block: &'a Block, fr: &mut Frame) {
        for stmt in block.stmts() {
            if self.budget == 0 || self.hit.is_some() {
                return;
            }
            self.budget -= 1;
            self.stmt(stmt, fr);
        }
        if let Some(LastStmt::Return(r)) = block.last_stmt() {
            for e in r.returns() {
                self.eval(e, fr);
            }
        }
    }

    fn assign(&mut self, path: String, value: Option<String>, line: usize, fr: &mut Frame) {
        let value = self.dependency(value);
        match value {
            Some(label) => {
                if is_reward_target(&path) && path.contains('.') {
                    self.report(line, label.clone());
                }
                fr.tainted.insert(path, label);
            }
            None => {
                fr.tainted.remove(&path);
            }
        }
    }

    fn stmt(&mut self, stmt: &'a Stmt, fr: &mut Frame) {
        let line = line_of(stmt);
        match stmt {
            Stmt::LocalAssignment(la) => {
                let exprs: Vec<&'a Expression> = la.expressions().iter().collect();
                let vals: Vec<Option<String>> = exprs.iter().map(|e| self.eval(e, fr)).collect();
                for (i, name) in la.names().iter().enumerate() {
                    let name = ident(name);
                    let v = vals
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| vals.last().cloned().flatten());
                    let aliases_client = exprs
                        .get(i)
                        .and_then(|e| path_of(e))
                        .is_some_and(|p| fr.client.contains(&p));
                    if aliases_client {
                        fr.client.insert(name.clone());
                    } else {
                        fr.client.remove(&name);
                    }
                    self.assign(name, v, line, fr);
                }
            }
            Stmt::Assignment(a) => {
                let vals: Vec<Option<String>> =
                    a.expressions().iter().map(|e| self.eval(e, fr)).collect();
                for (i, v) in a.variables().iter().enumerate() {
                    self.eval_var(v, fr);
                    if let Some(p) = var_path(v) {
                        self.assign(p, vals.get(i).cloned().flatten(), line, fr);
                    }
                }
            }
            Stmt::CompoundAssignment(c) => {
                let rhs = self.eval(c.rhs(), fr);
                if let Some(p) = var_path(c.lhs()) {
                    let rhs = rhs.or_else(|| fr.tainted.get(&p).cloned());
                    self.assign(p, rhs, line, fr);
                }
            }
            Stmt::FunctionCall(call) => {
                let suffixes: Vec<&'a Suffix> = call.suffixes().collect();
                self.chain(call.prefix(), &suffixes, line, fr);
            }
            Stmt::If(i) => {
                let mut arms = vec![(i.condition(), i.block())];
                for ei in i.else_if().into_iter().flatten() {
                    arms.push((ei.condition(), ei.block()));
                }
                let mut tested: Option<String> = None;
                for (cond, block) in arms {
                    tested = tested.or(self.eval(cond, fr));
                    self.branch(tested.clone(), block, fr);
                }
                if let Some(b) = i.else_block() {
                    self.branch(tested, b, fr);
                }
            }
            Stmt::While(w) => {
                let c = self.eval(w.condition(), fr);
                self.branch(c, w.block(), fr);
            }
            Stmt::Repeat(r) => {
                self.block(r.block(), fr);
                self.eval(r.until(), fr);
            }
            Stmt::NumericFor(f) => {
                let mut c = self.eval(f.start(), fr);
                c = c.or(self.eval(f.end(), fr));
                self.branch(c, f.block(), fr);
            }
            Stmt::GenericFor(f) => {
                for e in f.expressions() {
                    self.eval(e, fr);
                }
                self.block(f.block(), fr);
            }
            Stmt::Do(d) => self.block(d.block(), fr),
            _ => {}
        }
    }

    fn branch(&mut self, tested: Option<String>, block: &'a Block, fr: &mut Frame) {
        let pushed = tested.is_some();
        if let Some(t) = tested {
            self.context.push(t);
        }
        // A branch may not run, so a value it overwrites (`if late then hits = 0 end`)
        // still holds the outcome afterwards.
        let before = fr.tainted.clone();
        self.block(block, fr);
        for (k, v) in before {
            fr.tainted.entry(k).or_insert(v);
        }
        if pushed {
            self.context.pop();
        }
    }

    fn eval_var(&mut self, v: &'a Var, fr: &mut Frame) -> Option<String> {
        match v {
            Var::Name(n) => fr.tainted.get(&ident(n)).cloned(),
            Var::Expression(ve) => {
                let suffixes: Vec<&'a Suffix> = ve.suffixes().collect();
                self.chain(ve.prefix(), &suffixes, line_of(v), fr)
            }
            _ => None,
        }
    }

    fn eval(&mut self, e: &'a Expression, fr: &mut Frame) -> Option<String> {
        let line = line_of(e);
        match e {
            Expression::Var(v) => self.eval_var(v, fr),
            Expression::FunctionCall(call) => {
                let suffixes: Vec<&'a Suffix> = call.suffixes().collect();
                self.chain(call.prefix(), &suffixes, line, fr)
            }
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.eval(expression, fr),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                let l = self.eval(lhs, fr);
                let r = self.eval(rhs, fr);
                l.or(r)
            }
            Expression::IfExpression(ie) => {
                let mut out = self.eval(ie.condition(), fr);
                out = out.or(self.eval(ie.if_expression(), fr));
                for ei in ie.else_if_expressions().into_iter().flatten() {
                    out = out.or(self.eval(ei.condition(), fr));
                    out = out.or(self.eval(ei.expression(), fr));
                }
                out.or(self.eval(ie.else_expression(), fr))
            }
            Expression::TableConstructor(t) => {
                let mut out = None;
                for field in t.fields() {
                    let v = match field {
                        Field::ExpressionKey { value, .. } => self.eval(value, fr),
                        Field::NameKey { value, .. } => self.eval(value, fr),
                        Field::NoKey(value) => self.eval(value, fr),
                        _ => None,
                    };
                    out = out.or(v);
                }
                out
            }
            _ => None,
        }
    }

    fn chain(
        &mut self,
        prefix: &'a Prefix,
        suffixes: &[&'a Suffix],
        line: usize,
        fr: &mut Frame,
    ) -> Option<String> {
        let (mut cur, mut path) = match prefix {
            Prefix::Name(n) => {
                let p = ident(n);
                (fr.tainted.get(&p).cloned(), Some(p))
            }
            Prefix::Expression(e) => (self.eval(e, fr), None),
            _ => (None, None),
        };
        for (i, s) in suffixes.iter().enumerate() {
            match s {
                Suffix::Index(_) => {
                    if let Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) = s {
                        self.eval(expression, fr);
                    }
                    let key = index_key(s);
                    let from_client = path
                        .as_deref()
                        .is_some_and(|p| fr.client.contains(p.split('.').next().unwrap_or(p)));
                    path = match (path, &key) {
                        (Some(p), Some(k)) => Some(format!("{p}.{k}")),
                        _ => None,
                    };
                    cur = match &path {
                        Some(p) if fr.tainted.contains_key(p) => fr.tainted.get(p).cloned(),
                        Some(p) if from_client && key.as_deref().is_some_and(is_outcome_name) => {
                            Some(p.clone())
                        }
                        _ => cur,
                    };
                }
                Suffix::Call(Call::AnonymousCall(a)) => {
                    let text = callee_text(prefix, &suffixes[..i]);
                    cur = self.call(text, &args_of(a), line, fr);
                    path = None;
                }
                Suffix::Call(Call::MethodCall(m)) => {
                    let method = ident(m.name());
                    let args = args_of(m.args());
                    let mut vals: Vec<Option<String>> =
                        args.iter().map(|a| self.eval(a, fr)).collect();
                    if method == "SetAttribute" {
                        let key = args.first().and_then(|a| string_literal(a));
                        let v = self.dependency(vals.get(1).cloned().flatten());
                        if let (Some(k), Some(label)) = (key, v) {
                            if is_reward_target(&k) {
                                self.report(line, label);
                            }
                        }
                    } else if is_reward_call(&method) {
                        if let Some(label) = self.dependency(vals.iter().flatten().next().cloned())
                        {
                            self.report(line, label);
                        }
                    }
                    if let Some(r) = callee_text(prefix, &suffixes[..i]) {
                        self.follow(&format!("{r}:{method}"), &args, &vals, line, fr, true);
                    }
                    cur = vals.drain(..).flatten().next();
                    path = None;
                }
                _ => {}
            }
        }
        cur
    }

    fn call(
        &mut self,
        text: Option<String>,
        args: &[&'a Expression],
        line: usize,
        fr: &mut Frame,
    ) -> Option<String> {
        let vals: Vec<Option<String>> = args.iter().map(|a| self.eval(a, fr)).collect();
        let name = text.unwrap_or_default();
        let first = vals.iter().flatten().next().cloned();
        if !name.is_empty() && is_reward_call(&name) {
            if let Some(label) = self.dependency(first.clone()) {
                self.report(line, label);
            }
        }
        if !name.is_empty() {
            self.follow(&name, args, &vals, line, fr, false);
        }
        // `task.spawn(PullService.commit, p, c)`, `pcall(save, p, v)`: the function
        // runs with the remaining arguments.
        let skip = match name.as_str() {
            "task.spawn" | "task.defer" | "pcall" | "coroutine.wrap" => Some(1),
            "task.delay" | "xpcall" => Some(2),
            _ => None,
        };
        if let Some(skip) = skip {
            let target = if name == "task.delay" {
                args.get(1)
            } else {
                args.first()
            };
            if let Some(f) = target.and_then(|a| path_of(a)) {
                let rest = args.get(skip..).unwrap_or(&[]);
                let rest_vals = vals.get(skip..).unwrap_or(&[]);
                self.follow(&f, rest, rest_vals, line, fr, false);
            }
        }
        first
    }

    /// Follows a call into a same-script function, with its parameters bound to the
    /// outcomes passed in.
    fn follow(
        &mut self,
        name: &str,
        args: &[&'a Expression],
        vals: &[Option<String>],
        line: usize,
        fr: &Frame,
        method: bool,
    ) {
        let Some(body) = self.view.functions.get(name).copied() else {
            return;
        };
        let passes_client = args
            .iter()
            .any(|a| path_of(a).is_some_and(|ap| fr.client.contains(&ap)));
        if vals.iter().all(Option::is_none) && self.context.is_empty() && !passes_client {
            return;
        }
        if self.depth >= MAX_CALL_DEPTH || self.stack.contains(&(body as *const _)) {
            return;
        }
        let mut callee = Frame::default();
        let params: Vec<String> = body
            .parameters()
            .iter()
            .filter_map(|p| match p {
                Parameter::Name(n) => Some(ident(n)),
                _ => None,
            })
            .collect();
        // `obj:method(a)` binds `self` first when declared with `:`.
        let offset = usize::from(method && params.first().is_some_and(|p| p == "self"));
        for (i, p) in params.iter().enumerate().skip(offset) {
            let k = i - offset;
            if let Some(Some(label)) = vals.get(k) {
                callee.tainted.insert(p.clone(), label.clone());
            }
            if args
                .get(k)
                .and_then(|a| path_of(a))
                .is_some_and(|ap| fr.client.contains(&ap))
            {
                callee.client.insert(p.clone());
                // A forwarded client value (`function(p, c) commit(p, c) end`) is an
                // outcome when the function that receives it names it one.
                if is_outcome_name(p) {
                    callee.tainted.entry(p.clone()).or_insert_with(|| p.clone());
                }
            }
        }
        let site = self.site_line;
        self.site_line = Some(site.unwrap_or(line));
        self.depth += 1;
        self.stack.push(body as *const _);
        self.block(body.block(), &mut callee);
        self.stack.pop();
        self.depth -= 1;
        self.site_line = site;
    }
}

fn path_of(e: &Expression) -> Option<String> {
    match strip(e) {
        Expression::Var(v) => var_path(v),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::ast_taint::index_view;
    use crate::parse_guard::with_parsed_ast;

    fn outcome(src: &str) -> Vec<(usize, String)> {
        with_parsed_ast(src, |ast| {
            let view = index_view(ast, "ServerScriptService/T");
            view.handlers
                .iter()
                .filter_map(|h| super::client_outcome(&view, h).unwrap())
                .collect::<Vec<_>>()
        })
        .unwrap()
    }

    /// Tow That Car's CommitTiming, written as a plain handler.
    const COMMIT: &str = r#"local TowMath = require(game.ReplicatedStorage.Shared.TowMath)
local PlayerService = require(script.Parent.PlayerService)
local busy = {}
Commit.OnServerEvent:Connect(function(player, cursor01)
    if busy[player] or type(cursor01) ~= "number" or cursor01 ~= cursor01 then
        return
    end
    busy[player] = true
    local timing = TowMath.timingFromCursor(cursor01)
    local dist = TowMath.pullDistanceM(player:GetAttribute("FuelPower") or 10, timing)
    local bonus = math.floor(100 * TowMath.timingHookCashMult(timing))
    PlayerService.addCash(player, bonus)
end)
"#;

    /// Tow That Car's GrabResult: hits clamped, then used as a luck multiplier.
    const GRAB: &str = r#"local DropMath = require(game.ReplicatedStorage.Shared.DropMath)
local pending = {}
local function rollFor(player, entry, hits)
    local grabLuckMult = 1 + math.min(60, hits * 10) / 100
    local luck = entry.luck * grabLuckMult
    local roll = DropMath.roll(entry.biomeIndex, luck, function() return 0.5 end)
end
Grab.OnServerEvent:Connect(function(player, payload)
    local entry = pending[player]
    if not (entry and type(payload) == "table") then return end
    local raw = payload.hits
    local hits = if type(raw) == "number" and raw == raw
        then math.clamp(math.floor(raw), 0, entry.maxHits)
        else 0
    rollFor(player, entry, hits)
end)
"#;

    #[test]
    fn tow_that_car_commit_timing_and_grab_result() {
        assert_eq!(outcome(COMMIT), vec![(12, "cursor01".to_string())]);
        assert_eq!(outcome(GRAB), vec![(15, "payload.hits".to_string())]);
    }

    #[test]
    fn forwarded_values_and_conditional_resets_keep_the_outcome() {
        // A wrapper with a generic name, run through task.spawn, into a function that
        // names its parameter an outcome.
        let wrapped = "local function commit(player, cursor01)\n    PlayerService.addCash(player, 10 * grade(cursor01))\nend\nR.OnServerEvent:Connect(function(p, c)\n    task.spawn(commit, p, c)\nend)\n";
        assert_eq!(outcome(wrapped), vec![(5, "cursor01".to_string())]);

        // Zeroing the value in a branch that may not run does not clean it.
        let reset = "R.OnServerEvent:Connect(function(player, payload)\n    local hits = math.clamp(payload.hits, 0, 5)\n    if tooFast(player) then\n        hits = 0\n    end\n    local roll = pick(player, Drops.roll(1 + hits / 5))\nend)\n";
        assert_eq!(outcome(reset), vec![(6, "payload.hits".to_string())]);

        // A forwarded client value under a plain name is not an outcome.
        let qty = "local function buy(player, qty)\n    PlayerService.addCash(player, -10 * qty)\nend\nR.OnServerEvent:Connect(function(p, n)\n    task.spawn(buy, p, n)\nend)\n";
        assert!(outcome(qty).is_empty());
    }

    #[test]
    fn branches_chosen_by_an_outcome_count() {
        let src = "R.OnServerEvent:Connect(function(player, data)\n    if data.score > 1000 then\n        Rewards.give(player, \"Trophy\")\n    end\nend)\n";
        assert_eq!(outcome(src), vec![(3, "data.score".to_string())]);
        let attr = "R.OnServerEvent:Connect(function(player, accuracy)\n    player:SetAttribute(\"Cash\", player:GetAttribute(\"Cash\") + accuracy * 5)\nend)\n";
        assert_eq!(outcome(attr), vec![(2, "accuracy".to_string())]);
    }

    #[test]
    fn client_choices_and_server_recomputes_are_not_outcomes() {
        // A quantity or item id is a choice the server prices; not an outcome.
        let buy = "R.OnServerEvent:Connect(function(player, itemId, qty)\n    Inventory.Grant(player, itemId, qty)\nend)\n";
        assert!(outcome(buy).is_empty());
        // The server recomputes the hits and ignores the client's number.
        let recompute = "local function countHits(p) return 3 end\nR.OnServerEvent:Connect(function(player, payload)\n    local claimed = payload.hits\n    local hits = countHits(player)\n    DropMath.roll(1, hits)\nend)\n";
        assert!(outcome(recompute).is_empty());
        // An outcome that is only logged reaches no reward.
        let logged = "R.OnServerEvent:Connect(function(player, score)\n    print(score)\nend)\n";
        assert!(outcome(logged).is_empty());
    }
}
