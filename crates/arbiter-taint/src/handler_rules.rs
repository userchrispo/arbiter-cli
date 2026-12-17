//! Rules evaluated per client-reachable handler. Every guard must sit in the
//! same handler as the sink it protects, and taint follows `local` aliases.
use super::scope::Handler;
use super::{contains_ident, mask_to_labels, Confidence, Finding, ScriptUnit, Severity, TaintMask};

pub(crate) struct View<'a> {
    pub handler: &'a Handler,
    pub lines: &'a [&'a str],
    pub body: std::ops::Range<usize>,
    /// Byte offset of the parameter list on the first body line.
    first_offset: usize,
    /// Body text with insignificant whitespace removed, for guard matching.
    pub compact: String,
    pub lower: String,
    /// Tainted identifier and the handler parameters it derives from.
    pub tainted: Vec<(String, Vec<String>)>,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Substring search that will not match inside a longer identifier.
pub(crate) fn contains_bounded(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    let check_left = is_ident_byte(n[0]);
    let check_right = is_ident_byte(n[n.len() - 1]);
    let mut from = 0;
    while let Some(rel) = hay[from..].find(needle) {
        let i = from + rel;
        let left_ok = !check_left || i == 0 || !is_ident_byte(h[i - 1]);
        let end = i + n.len();
        let right_ok = !check_right || end == h.len() || !is_ident_byte(h[end]);
        if left_ok && right_ok {
            return true;
        }
        from = i + 1;
    }
    false
}

/// Drops whitespace except a single space between two word characters, so
/// `if typeof( qty ) ~= "number" or qty ~= qty` becomes
/// `if typeof(qty)~="number"or qty~=qty` and identifier boundaries survive.
pub(crate) fn normalize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space {
            let prev_word = out.as_bytes().last().is_some_and(|&b| is_ident_byte(b));
            if prev_word && ch.is_ascii() && is_ident_byte(ch as u8) {
                out.push(' ');
            }
            pending_space = false;
        }
        out.push(ch);
    }
    out
}

/// Removes `[...]` contents: indexing a server table with a client key yields
/// server data, not a client-chosen number.
pub(crate) fn strip_brackets(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for ch in s.chars() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Byte offset of the `=` in an assignment, ignoring `==`, `~=`, `<=`, `>=`.
fn assignment_eq(line: &str) -> Option<usize> {
    let b = line.as_bytes();
    (0..b.len()).find(|&i| {
        b[i] == b'='
            && b.get(i + 1) != Some(&b'=')
            && (i == 0 || !matches!(b[i - 1], b'=' | b'~' | b'<' | b'>'))
    })
}

impl<'a> View<'a> {
    pub fn new(handler: &'a Handler, lines: &'a [&'a str]) -> Self {
        let body = handler.range(lines.len());
        let mut text = String::new();
        for (n, i) in body.clone().enumerate() {
            if n == 0 {
                text.extend(lines[i].chars().skip(handler.start_col));
            } else {
                text.push('\n');
                text.push_str(lines[i]);
            }
        }
        let compact = normalize(&text);
        let lower = text.to_ascii_lowercase();
        let mut tainted: Vec<(String, Vec<String>)> = handler
            .params
            .iter()
            .map(|p| (p.clone(), vec![p.clone()]))
            .collect();
        // One forward pass follows `local a = f(param)` and `local b = a * 2`.
        for line in &lines[body.clone()] {
            let t = line.trim();
            let Some(rest) = t.strip_prefix("local ") else {
                continue;
            };
            if rest.starts_with("function") {
                continue;
            }
            let Some(eq) = assignment_eq(rest) else {
                continue;
            };
            let rhs = strip_brackets(&rest[eq + 1..]);
            let mut roots: Vec<String> = Vec::new();
            for (name, r) in &tainted {
                if contains_ident(&rhs, name) {
                    for root in r {
                        if !roots.contains(root) {
                            roots.push(root.clone());
                        }
                    }
                }
            }
            if roots.is_empty() {
                continue;
            }
            for lhs in rest[..eq].split(',') {
                let name = lhs.split(':').next().unwrap_or("").trim();
                if !name.is_empty() && name.bytes().all(is_ident_byte) {
                    tainted.retain(|(n, _)| n != name);
                    tainted.push((name.to_string(), roots.clone()));
                }
            }
        }
        let first_offset = lines
            .get(body.start)
            .and_then(|l| l.char_indices().nth(handler.start_col).map(|(b, _)| b))
            .unwrap_or(0);
        View {
            handler,
            lines,
            body,
            first_offset,
            compact,
            lower,
            tainted,
        }
    }

    /// Handler parameters whose data reaches `code`, in declaration order.
    pub fn roots_in(&self, code: &str) -> Vec<String> {
        let mut roots = Vec::new();
        for (name, r) in &self.tainted {
            if contains_ident(code, name) {
                for root in r {
                    if !roots.contains(root) {
                        roots.push(root.clone());
                    }
                }
            }
        }
        roots.sort_by_key(|r| self.handler.params.iter().position(|p| p == r));
        roots
    }

    /// Identifiers derived from `root`, the parameter itself included.
    pub fn aliases<'s>(&'s self, root: &'s str) -> impl Iterator<Item = &'s str> + 's {
        self.tainted
            .iter()
            .filter(move |(_, r)| r.iter().any(|x| x == root))
            .map(|(n, _)| n.as_str())
    }

    /// True when the compact body holds `pattern` with `@` replaced by any
    /// alias of `root`, matched on identifier boundaries.
    pub fn guard(&self, root: &str, pattern: &str) -> bool {
        self.aliases(root)
            .any(|a| contains_bounded(&self.compact, &pattern.replace('@', a)))
    }

    /// Body lines; the first starts at the parameter list, so the connecting
    /// expression (`GrantReward.OnServerEvent:Connect(`) is never a sink.
    pub fn lines_enumerated(&self) -> impl Iterator<Item = (usize, &'a str)> + '_ {
        let (lines, start, offset) = (self.lines, self.body.start, self.first_offset);
        self.body.clone().map(move |i| {
            let line = lines[i];
            (
                i,
                if i == start {
                    &line[offset.min(line.len())..]
                } else {
                    line
                },
            )
        })
    }

    fn type_checked(&self, root: &str, ty: &str) -> bool {
        let quoted = format!("\"{ty}\"");
        (self.guard(root, "typeof(@)") || self.guard(root, "type(@)"))
            && self.compact.contains(&quoted)
    }

    fn any_type_check(&self, root: &str) -> bool {
        self.guard(root, "typeof(@)")
            || self.guard(root, "type(@)")
            || self.guard(root, "tonumber(@)")
            || self.guard(root, "tostring(@)")
            || self.aliases(root).any(|a| {
                [
                    "t.number(",
                    "t.integer(",
                    "t.string(",
                    "t.Vector3(",
                    "t.CFrame(",
                    "t.Instance",
                ]
                .iter()
                .any(|v| self.compact.contains(&format!("{v}{a}")))
            })
    }

    fn t_numeric(&self, root: &str) -> bool {
        // The `t` library's number checks reject NaN.
        self.aliases(root).any(|a| {
            [
                "t.number(",
                "t.integer(",
                "t.numberPositive(",
                "t.numberConstrained(",
                "t.numberMin(",
                "t.numberMax(",
            ]
            .iter()
            .any(|v| self.compact.contains(&format!("{v}{a})")))
        })
    }
}

pub(crate) struct Emit<'a> {
    pub script: &'a ScriptUnit,
    pub lines: &'a [&'a str],
    pub ast_verified: bool,
}

impl Emit<'_> {
    #[allow(clippy::too_many_arguments)]
    fn push(
        &self,
        out: &mut Vec<Finding>,
        rule: &str,
        title: &str,
        category: &str,
        severity: Severity,
        confidence: Confidence,
        idx: usize,
        target: Option<String>,
        message: String,
        remediation: String,
        taint: Vec<String>,
    ) {
        out.push(Finding {
            rule_id: rule.into(),
            title: title.into(),
            category: category.into(),
            severity,
            confidence,
            roblox_path: self.script.roblox_path.clone(),
            disk_path: self
                .script
                .disk_path
                .as_ref()
                .map(|p| p.display().to_string()),
            line: idx + 1,
            target_param: target,
            code_excerpt: self.lines[idx].trim().to_string(),
            message,
            remediation,
            remaining_taint: taint,
            ast_verified: self.ast_verified,
        });
    }
}

const CURRENCY_WORDS: &[&str] = &[
    "coins",
    "gems",
    "cash",
    "gold",
    "money",
    "currency",
    "credits",
    "balance",
    "bucks",
    "diamonds",
    "leaderstats",
    "inventory",
    "price",
    "cost",
    "points",
    "tokens",
    "stock",
];

fn is_arithmetic(code: &str) -> bool {
    if code.contains("-=") || code.contains("+=") || code.contains("*=") || code.contains('*') {
        return true;
    }
    assignment_eq(code).is_some_and(|eq| code[eq + 1..].contains(['+', '-']))
}

/// ARB-001: client number reaches currency math without type and NaN checks.
pub(crate) fn economy_nan(v: &View, e: &Emit, out: &mut Vec<Finding>) {
    let sink = v.lines_enumerated().find_map(|(i, l)| {
        let code = strip_brackets(l);
        let low = code.to_ascii_lowercase();
        let economic = CURRENCY_WORDS.iter().any(|w| low.contains(w)) || low.contains("grant");
        if !economic || !(is_arithmetic(&code) || low.contains("grant")) {
            return None;
        }
        v.roots_in(&code).into_iter().next().map(|root| (i, root))
    });
    let Some((idx, p)) = sink else { return };

    let mut mask = TaintMask::UNTRUSTED_TYPE
        | TaintMask::MAY_BE_NAN
        | TaintMask::MAY_BE_INF
        | TaintMask::MAY_BE_NEGATIVE
        | TaintMask::MAY_BE_FRACTIONAL;
    let t_lib = v.t_numeric(&p);
    if v.type_checked(&p, "number") || t_lib {
        mask.remove(TaintMask::UNTRUSTED_TYPE);
    }
    if t_lib
        || v.guard(&p, "@~=@")
        || v.guard(&p, "@==@")
        || v.guard(&p, "math.isnan(@")
        || v.guard(&p, "math.isfinite(@")
    {
        mask.remove(TaintMask::MAY_BE_NAN);
    }
    if v.compact.contains("math.huge")
        || v.guard(&p, "math.isfinite(@")
        || v.guard(&p, "math.clamp(@")
        || v.guard(&p, "math.min(@")
        || v.guard(&p, "@>")
    {
        mask.remove(TaintMask::MAY_BE_INF);
    }
    if ["@<=0", "@<1", "@<0", "@>0", "@>=1", "math.max(@"]
        .iter()
        .any(|g| v.guard(&p, g))
    {
        mask.remove(TaintMask::MAY_BE_NEGATIVE);
    }
    if v.guard(&p, "math.floor(@") || v.guard(&p, "@%1") {
        mask.remove(TaintMask::MAY_BE_FRACTIONAL);
    }
    if !(mask.contains(TaintMask::MAY_BE_NAN) || mask.contains(TaintMask::UNTRUSTED_TYPE)) {
        return;
    }
    // Point at the naive `<= 0` guard when the handler has one: the patch
    // inserts the strict guard right above it.
    let report = v
        .lines_enumerated()
        .take_while(|(i, _)| *i <= idx)
        .find(|(_, l)| {
            contains_ident(l, &p)
                && (l.contains("<= 0") || l.contains("< 1"))
                && !l.contains("typeof(")
        })
        .map(|(i, _)| i)
        .unwrap_or(idx);
    e.push(
        out,
        "ARB-001",
        "NaN / math.huge shop quantity bypass",
        "Economy",
        Severity::Critical,
        Confidence::HighStatic,
        report,
        Some(p.clone()),
        format!("Client argument `{p}` reaches currency/inventory math in this handler without typeof(...) == \"number\" and NaN ({p} ~= {p}) checks; NaN passes every comparison, so `{p} <= 0` style guards silently accept it."),
        "Guard with: if typeof(qty) ~= \"number\" or qty ~= qty or qty <= 0 or qty > 99 or math.floor(qty) ~= qty then return end".into(),
        mask_to_labels(mask),
    );
}

const STRING_HINTS: &[&str] = &[
    "name", "bio", "title", "label", "text", "msg", "message", "desc", "note", "str", "chat",
    "tag", "nick", "pet", "motto", "caption", "slogan",
];

/// Splits the arguments that follow an opening parenthesis at the first
/// top-level comma. Strings are not tracked; keys rarely contain commas.
fn first_arg(after_paren: &str) -> &str {
    let mut depth = 0i32;
    for (i, ch) in after_paren.char_indices() {
        match ch {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' if depth == 0 => return &after_paren[..i],
            ')' | '}' | ']' => depth -= 1,
            ',' if depth == 0 => return &after_paren[..i],
            _ => {}
        }
    }
    after_paren
}

fn call_args<'s>(line: &'s str, method: &str) -> Option<&'s str> {
    line.find(method).map(|p| &line[p + method.len()..])
}

/// ARB-002: a client string is persisted without `utf8.len` validation.
pub(crate) fn utf8_datastore(v: &View, e: &Emit, file_utf8_helper: bool, out: &mut Vec<Finding>) {
    if v.compact.contains("utf8.len(") || file_utf8_helper {
        return;
    }
    // `direct`: the value is stored as-is (`= name`, `SetAsync(key, name)`),
    // so an argument with no type check at all may be a string.
    let string_capable = |p: &str, direct: bool| -> bool {
        if v.type_checked(p, "number") || v.guard(p, "tonumber(@)") || v.t_numeric(p) {
            return false;
        }
        let lp = p.to_ascii_lowercase();
        v.guard(p, "@:string")
            || v.type_checked(p, "string")
            || STRING_HINTS.iter().any(|h| lp.contains(h))
            || (direct && !v.any_type_check(p))
    };
    let is_direct = |expr: &str| {
        let e = expr.trim().trim_end_matches([')', ';']).trim();
        v.tainted.iter().any(|(n, _)| n == e)
    };
    let mut after_update = false;
    for (i, l) in v.lines_enumerated() {
        let mut candidates: Vec<(String, bool)> = Vec::new();
        for method in [":SetAsync(", ":UpdateAsync("] {
            if let Some(args) = call_args(l, method) {
                // The key is ARB-015's concern; only the value matters here.
                let value = args[first_arg(args).len()..].trim_start_matches(',');
                let direct = is_direct(first_arg(value));
                candidates.extend(v.roots_in(value).into_iter().map(|r| (r, direct)));
                after_update |= method == ":UpdateAsync(";
            }
        }
        if let Some(eq) = assignment_eq(l) {
            let lhs = l[..eq].to_ascii_lowercase();
            let rhs = &l[eq + 1..];
            let compound = lhs.ends_with(['+', '-', '*', '/']);
            if lhs.contains("data") || (after_update && !l.trim_start().starts_with("local ")) {
                let direct = !compound && is_direct(rhs);
                candidates.extend(v.roots_in(rhs).into_iter().map(|r| (r, direct)));
            }
        }
        if let Some((p, _)) = candidates
            .into_iter()
            .find(|(p, direct)| string_capable(p, *direct))
        {
            e.push(
                out,
                "ARB-002",
                "Invalid UTF-8 DataStore rollback duplication",
                "DataStore",
                Severity::Critical,
                Confidence::HighStatic,
                i,
                Some(p.clone()),
                format!("Client-controlled `{p}` reaches DataStore persistence without utf8.len() validation; invalid UTF-8 makes the save throw, which can roll back traded items."),
                "Validate strings before saving: if typeof(str) ~= \"string\" or not utf8.len(str) or #str > 24 then return end".into(),
                mask_to_labels(TaintMask::INVALID_UTF8 | TaintMask::UNBOUNDED_LEN),
            );
            return;
        }
    }
}

const DATASTORE_KEY_CALLS: &[&str] = &[
    ":GetAsync(",
    ":SetAsync(",
    ":UpdateAsync(",
    ":RemoveAsync(",
    ":IncrementAsync(",
    ":GetDataStore(",
];

/// ARB-015 (key injection): a client value selects which DataStore key is read
/// or written, so a player can load or overwrite someone else's record.
pub(crate) fn datastore_key_injection(v: &View, e: &Emit, out: &mut Vec<Finding>) {
    let src = &e.script.source;
    if !(src.contains("DataStore") || src.contains("MemoryStore")) {
        return;
    }
    for (i, l) in v.lines_enumerated() {
        if l.contains("HttpService") {
            continue;
        }
        for call in DATASTORE_KEY_CALLS {
            let Some(args) = call_args(l, call) else {
                continue;
            };
            let key = first_arg(args);
            if key.contains("UserId") {
                continue;
            }
            let Some(p) = v.roots_in(key).into_iter().next() else {
                continue;
            };
            let allowlisted = v.aliases(&p).any(|a| {
                v.compact.contains(&format!("[{a}]"))
                    || v.compact.contains("table.find(") && contains_bounded(&v.compact, a)
                    || contains_bounded(&v.compact, &format!("{a}==\""))
                    || contains_bounded(&v.compact, &format!("{a}~=\""))
            });
            if allowlisted {
                continue;
            }
            e.push(
                out,
                "ARB-015",
                "DataStore key built from client-controlled input",
                "DataStore",
                Severity::High,
                Confidence::HighStatic,
                i,
                Some(p.clone()),
                format!("Client argument `{p}` selects the DataStore key without player.UserId scoping or an allowlist, so a player can read or overwrite another record."),
                "Derive keys from player.UserId on the server, or validate the client value against a server-side allowlist before using it in a key.".into(),
                vec!["DATASTORE_KEY_INJECTION".into()],
            );
            return;
        }
    }
}

const TRANSFORM_SINKS: &[&str] = &[
    ":PivotTo(",
    ".CFrame =",
    ":MoveTo(",
    ".Position =",
    ":SetPrimaryPartCFrame(",
    ":TranslateBy(",
    ".Velocity =",
    ".AssemblyLinearVelocity =",
    ":ApplyImpulse(",
    "CFrame.new(",
    "CFrame.lookAt(",
];

/// ARB-012: client Vector3/CFrame reaches a transform without a NaN check.
pub(crate) fn cframe_nan(v: &View, e: &Emit, out: &mut Vec<Finding>) {
    for (i, l) in v.lines_enumerated() {
        if !TRANSFORM_SINKS.iter().any(|s| l.contains(s)) {
            continue;
        }
        let Some(p) = v.roots_in(l).into_iter().find(|p| {
            !(v.guard(p, "@~=@")
                || v.guard(p, "@==@")
                || v.guard(p, "@.X~=@.X")
                || v.guard(p, "@.X==@.X")
                || v.guard(p, "@.Magnitude~=@.Magnitude")
                || v.guard(p, "@.Position~=@.Position")
                || v.guard(p, "math.isfinite(@"))
        }) else {
            continue;
        };
        e.push(
            out,
            "ARB-012",
            "Unvalidated CFrame/Vector3 NaN propagation",
            "Physics",
            Severity::High,
            Confidence::HighStatic,
            i,
            Some(p.clone()),
            format!("Client-supplied `{p}` is applied to a server transform without checking that every component is finite; a NaN position also passes `.Magnitude <` distance checks."),
            "Validate typeof(pos) == \"Vector3\" and pos == pos and math.abs(pos.X) < 1e4 before applying transforms.".into(),
            mask_to_labels(TaintMask::MAY_BE_NAN | TaintMask::MAY_BE_INF),
        );
        return;
    }
}

/// ARB-019: the client chooses the damage amount or the victim.
pub(crate) fn client_damage(v: &View, e: &Emit, out: &mut Vec<Finding>) {
    let verifies_hit = v.lower.contains(".magnitude")
        || v.lower.contains(":raycast(")
        || v.lower.contains("distance")
        || v.lower.contains("getpartsinpart")
        || v.lower.contains("getpartboundsinradius");
    for (i, l) in v.lines_enumerated() {
        let (receiver, amount) = if let Some(pos) = l.find(":TakeDamage(") {
            (&l[..pos], first_arg(&l[pos + ":TakeDamage(".len()..]))
        } else if let Some(pos) = l.find(".Health") {
            let rest = &l[pos + ".Health".len()..];
            let Some(eq) = assignment_eq(rest) else {
                continue;
            };
            if !rest[..eq].trim().is_empty() && !matches!(rest[..eq].trim(), "-" | "+") {
                continue;
            }
            (&l[..pos], &rest[eq + 1..])
        } else {
            continue;
        };
        let amount_root = v.roots_in(amount).into_iter().next();
        let target_root = v.roots_in(receiver).into_iter().next();
        let (p, message) = match (amount_root, target_root) {
            (Some(p), _) => (p.clone(), format!("Client argument `{p}` sets how much health changes; an exploiter can send any amount, including NaN or -math.huge.")),
            (None, Some(p)) if !verifies_hit => (p.clone(), format!("Client argument `{p}` chooses which Humanoid takes damage, with no server-side distance or raycast check in this handler.")),
            _ => continue,
        };
        e.push(
            out,
            "ARB-019",
            "Client-authoritative damage or health change",
            "Combat",
            Severity::High,
            Confidence::HighStatic,
            i,
            Some(p),
            message,
            "Have the client send intent (origin, aim, the part it believes it hit); compute damage from server-side weapon data and verify the hit with distance or a server raycast.".into(),
            vec!["CLIENT_AUTHORITATIVE_DAMAGE".into()],
        );
        return;
    }
}

const AUTHORITY_ACTIONS: &[&str] = &[
    ":Destroy(",
    ":Kick(",
    ":Remove(",
    ":ClearAllChildren(",
    ":BreakJoints(",
    ".Parent=",
    ".leaderstats",
    ":SetAttribute(",
    ":SetNetworkOwner(",
    ".Anchored=",
    ".Value=",
];

/// ARB-020: the client hands the server an Instance and the server acts on it
/// without checking where it lives or whether the sender may touch it.
pub(crate) fn unverified_instance(v: &View, e: &Emit, out: &mut Vec<Finding>) {
    let permissioned = [
        "admin",
        "permission",
        "getrankingroup",
        "isingroup",
        "whitelist",
        "allowlist",
        "isowner",
        "creatorid",
        "privateserverownerid",
        "canedit",
        "authorized",
    ]
    .iter()
    .any(|w| v.lower.contains(w));
    if permissioned {
        return;
    }
    for (i, l) in v.lines_enumerated() {
        let compact = normalize(l);
        let Some(p) = v.handler.params.iter().find(|p| {
            v.aliases(p).any(|a| {
                AUTHORITY_ACTIONS.iter().any(|act| {
                    let needle = format!("{a}{act}");
                    contains_bounded(&compact, &needle) && !compact.contains(&format!("{needle}="))
                })
            })
        }) else {
            continue;
        };
        let verified = [
            "@:IsDescendantOf(",
            "@.Parent==",
            "@.Parent~=",
            ":IsAncestorOf(@",
            "GetPlayerFromCharacter(@",
            "@:FindFirstAncestor",
            "@==",
            "@~=",
            "==@",
            "~=@",
        ]
        .iter()
        .any(|g| v.guard(p, g) && !v.guard(p, &format!("{g}nil")));
        if verified {
            continue;
        }
        e.push(
            out,
            "ARB-020",
            "Remote acts on an unverified client-supplied Instance",
            "Authorization",
            Severity::High,
            Confidence::HighStatic,
            i,
            Some(p.clone()),
            format!("Handler modifies client-supplied `{p}` without checking its location (IsDescendantOf) or the sender's permission; an exploiter can pass any replicated Instance, including other players."),
            "Resolve targets on the server, check target:IsDescendantOf(expectedFolder) and target ~= nil ownership, and gate privileged actions behind a server-side permission check.".into(),
            vec!["UNVERIFIED_INSTANCE_AUTHORITY".into()],
        );
        return;
    }
}

const CODE_LOADERS: &[&str] = &[
    "require(",
    ":LoadAsset(",
    ":LoadAssetVersion(",
    "loadstring(",
    ":GetObjects(",
];

/// ARB-022: the client decides which code or asset the server loads.
pub(crate) fn remote_code_loading(v: &View, e: &Emit, out: &mut Vec<Finding>) {
    for (i, l) in v.lines_enumerated() {
        let Some(p) = CODE_LOADERS.iter().find_map(|c| {
            let arg = first_arg(call_args(l, c)?);
            // Picking a child of a server-owned folder is an allowlist lookup.
            if *c == "require(" && (arg.contains("FindFirstChild") || arg.contains("WaitForChild"))
            {
                return None;
            }
            let arg = if *c == "require(" {
                strip_brackets(arg)
            } else {
                arg.to_string()
            };
            v.roots_in(&arg).into_iter().next()
        }) else {
            continue;
        };
        e.push(
            out,
            "ARB-022",
            "Remote-controlled require or asset load",
            "Code Execution",
            Severity::Critical,
            Confidence::HighStatic,
            i,
            Some(p.clone()),
            format!("Client argument `{p}` chooses the module or asset the server loads, letting an exploiter run arbitrary published code with server authority."),
            "Map client choices to a fixed server-side table of ModuleScripts; never pass remote arguments to require, LoadAsset or loadstring.".into(),
            vec!["UNTRUSTED_CODE_EXEC".into()],
        );
        return;
    }
}

/// ARB-023: the server relays unvalidated client data to every client.
pub(crate) fn unvalidated_broadcast(v: &View, e: &Emit, out: &mut Vec<Finding>) {
    for (i, l) in v.lines_enumerated() {
        let Some(args) = call_args(l, ":FireAllClients(") else {
            continue;
        };
        let Some(p) = v
            .roots_in(args)
            .into_iter()
            .find(|p| !v.any_type_check(p) && !v.guard(p, "utf8.len(@"))
        else {
            continue;
        };
        e.push(
            out,
            "ARB-023",
            "Unvalidated client data relayed with FireAllClients",
            "Trust Boundary",
            Severity::Medium,
            Confidence::Advisory,
            i,
            Some(p.clone()),
            format!("Client argument `{p}` is rebroadcast to every client without type or content validation; the server acts as a relay for crafted tables, huge strings or NaN."),
            "Validate type, size and content on the server (and filter text with TextService) before rebroadcasting; send server-derived values where possible.".into(),
            vec!["UNVALIDATED_RELAY".into()],
        );
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_matching_respects_identifiers() {
        assert!(contains_bounded("if qty~=qty then", "qty~=qty"));
        assert!(!contains_bounded("ifqty~=qtythen", "qty~=qty"));
        assert!(!contains_bounded("maxqty>5", "qty>"));
        assert!(contains_bounded("(qty>5)", "qty>"));
        assert_eq!(first_arg("\"a\" .. key, value)"), "\"a\" .. key");
        assert_eq!(assignment_eq("a.Health -= dmg"), Some(10));
        assert_eq!(assignment_eq("if a == b then"), None);
        assert_eq!(
            normalize("if typeof( qty ) ~= \"number\" or\n qty ~= qty"),
            "if typeof(qty)~=\"number\"or qty~=qty"
        );
    }
}
