//! Waivers are Luau line comments, never string contents or block comments.
use super::{Finding, WaivedFinding};
use full_moon::tokenizer::{Lexer, LexerResult, TokenType};
use std::collections::HashMap;
use time::Date;

fn directives(source: &str) -> HashMap<usize, (String, bool)> {
    let mut found = HashMap::new();
    let mut lexer = Lexer::new(source, full_moon::ast::LuaVersion::luau());
    while let Some(next) = lexer.consume() {
        let LexerResult::Ok(token) = next else {
            // A broken string can change where a comment begins.
            return HashMap::new();
        };
        for trivia in token.leading_trivia().chain(token.trailing_trivia()) {
            if let TokenType::SingleLineComment { comment } = trivia.token_type() {
                if let Some(rest) = comment.trim_start().strip_prefix("arbiter-ignore") {
                    if rest.starts_with(char::is_whitespace) {
                        let pos = trivia.start_position();
                        let standalone = source[..pos.bytes()]
                            .rsplit('\n')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .is_empty();
                        found.insert(pos.line(), (rest.trim().to_owned(), standalone));
                    }
                }
            }
        }
    }
    found
}

fn date(text: &str) -> Option<Date> {
    let (year, rest) = text.split_once('-')?;
    let (month, day) = rest.split_once('-')?;
    if (year.len(), month.len(), day.len()) != (4, 2, 2)
        || ![year, month, day]
            .iter()
            .all(|s| s.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Date::from_calendar_date(
        year.parse().ok()?,
        time::Month::try_from(month.parse::<u8>().ok()?).ok()?,
        day.parse().ok()?,
    )
    .ok()
}

pub(super) fn apply(
    source: &str,
    today: Date,
    raw: &mut Vec<Finding>,
    findings: &mut Vec<Finding>,
    waived: &mut Vec<WaivedFinding>,
) {
    if raw.is_empty() || !source.contains("arbiter-ignore") {
        findings.append(raw);
        return;
    }
    let comments = directives(source);
    for mut f in raw.drain(..) {
        let directive = [f.line, f.line.saturating_sub(1)]
            .into_iter()
            .find_map(|line| {
                let (comment, standalone) = comments.get(&line)?;
                if line != f.line && !standalone {
                    return None;
                }
                let rest = comment.strip_prefix(&f.rule_id)?;
                (rest.is_empty() || rest.starts_with(':') || rest.starts_with(char::is_whitespace))
                    .then(|| rest.trim_start().trim_start_matches(':').trim())
            });
        let Some(text) = directive else {
            findings.push(f);
            continue;
        };
        let (reason, expires) = if let Some((reason, value)) = text.split_once("expires=") {
            let Some(expiry) = date(value) else {
                f.message
                    .push_str(" [INVALID WAIVER: expected expires=YYYY-MM-DD at the end]");
                findings.push(f);
                continue;
            };
            if expiry < today {
                f.message
                    .push_str(&format!(" [EXPIRED WAIVER: expired {value}]"));
                findings.push(f);
                continue;
            }
            (reason.trim(), Some(value.to_owned()))
        } else {
            (text, None)
        };
        waived.push(WaivedFinding {
            rule_id: f.rule_id,
            roblox_path: f.roblox_path,
            line: f.line,
            reason: if reason.is_empty() {
                "Inline waiver"
            } else {
                reason
            }
            .to_owned(),
            expires,
        });
    }
}
