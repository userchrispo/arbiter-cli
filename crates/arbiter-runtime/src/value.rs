//! Values that cross between Rust and the Luau world: fuzz arguments going in, and
//! snapshots, inbox messages and handler lists coming out.
//!
//! JSON can't hold NaN, infinities or strings that aren't UTF-8, and those are exactly
//! the values an exploit sends, so they are written as tagged objects
//! (`{"$num": "NaN"}`, `{"$bytes": "fffe"}`) and read back losslessly.

use mlua::{Lua, Table, Value as LuaValue};
use serde::de::{self, Deserializer};
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Nil,
    Bool(bool),
    Num(f64),
    Str(Vec<u8>),
    /// A Luau array (keys 1..n). `n` can exceed the length when trailing values are nil.
    Arr(Vec<Val>),
    /// A dictionary. Keys are kept in the order they were read (sorted on export).
    Map(Vec<(String, Val)>),
}

impl Val {
    pub fn str(s: &str) -> Val {
        Val::Str(s.as_bytes().to_vec())
    }

    pub fn map<I: IntoIterator<Item = (&'static str, Val)>>(items: I) -> Val {
        Val::Map(items.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    /// The Instance at this path (names from `game` down), as an argument.
    pub fn instance(path: &[String]) -> Val {
        Val::Map(vec![(
            "__path".into(),
            Val::Arr(path.iter().map(|s| Val::str(s)).collect()),
        )])
    }

    /// The Player object of the fake player with this user id, as an argument.
    pub fn player(user_id: i64) -> Val {
        Val::Map(vec![("__player".into(), Val::Num(user_id as f64))])
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Val::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Val::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Val> {
        match self {
            Val::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn items(&self) -> &[Val] {
        match self {
            Val::Arr(a) => a,
            _ => &[],
        }
    }

    pub fn entries(&self) -> &[(String, Val)] {
        match self {
            Val::Map(m) => m,
            _ => &[],
        }
    }

    /// Short human-readable form for reports (`NaN`, `"abc"`, `{seq = 3}`).
    pub fn describe(&self) -> String {
        match self {
            Val::Nil => "nil".into(),
            Val::Bool(b) => b.to_string(),
            Val::Num(n) => describe_num(*n),
            Val::Str(b) => match std::str::from_utf8(b) {
                Ok(s) if s.len() <= 40 => format!("{s:?}"),
                Ok(s) => format!(
                    "{:?}… ({} bytes)",
                    &s[..s.char_indices().nth(30).map_or(s.len(), |c| c.0)],
                    s.len()
                ),
                Err(_) => format!("<{} bytes, not UTF-8>", b.len()),
            },
            Val::Arr(a) => {
                let parts: Vec<String> = a.iter().take(6).map(Val::describe).collect();
                let more = if a.len() > 6 { ", …" } else { "" };
                format!("{{{}{more}}}", parts.join(", "))
            }
            Val::Map(m) => {
                if let Some(Val::Arr(p)) = self.get("__path") {
                    let names: Vec<String> = p
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect();
                    return names.join(".");
                }
                if let Some(Val::Num(id)) = self.get("__player") {
                    return format!("<Player {id}>");
                }
                let parts: Vec<String> = m
                    .iter()
                    .take(6)
                    .map(|(k, v)| format!("{k} = {}", v.describe()))
                    .collect();
                let more = if m.len() > 6 { ", …" } else { "" };
                format!("{{{}{more}}}", parts.join(", "))
            }
        }
    }

    pub fn to_lua(&self, lua: &Lua) -> mlua::Result<LuaValue> {
        Ok(match self {
            Val::Nil => LuaValue::Nil,
            Val::Bool(b) => LuaValue::Boolean(*b),
            Val::Num(n) => LuaValue::Number(*n),
            Val::Str(b) => LuaValue::String(lua.create_string(b)?),
            Val::Arr(a) => {
                let t = lua.create_table_with_capacity(a.len(), 1)?;
                for (i, v) in a.iter().enumerate() {
                    t.raw_set(i + 1, v.to_lua(lua)?)?;
                }
                // the length, so trailing nils survive; the Luau side strips it
                t.raw_set("__n", a.len())?;
                LuaValue::Table(t)
            }
            Val::Map(m) => {
                let t = lua.create_table_with_capacity(0, m.len())?;
                for (k, v) in m {
                    t.raw_set(k.as_str(), v.to_lua(lua)?)?;
                }
                LuaValue::Table(t)
            }
        })
    }

    /// Reads a Luau value. Tables with only keys 1..n (plus an optional `n`) become
    /// arrays; anything else becomes a map with string keys.
    pub fn from_lua(v: &LuaValue) -> Val {
        from_lua_depth(v, 0)
    }
}

fn describe_num(n: f64) -> String {
    if n.is_nan() {
        "NaN".into()
    } else if n == f64::INFINITY {
        "inf".into()
    } else if n == f64::NEG_INFINITY {
        "-inf".into()
    } else if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

fn from_lua_depth(v: &LuaValue, depth: usize) -> Val {
    match v {
        LuaValue::Nil => Val::Nil,
        LuaValue::Boolean(b) => Val::Bool(*b),
        LuaValue::Integer(i) => Val::Num(*i as f64),
        LuaValue::Number(n) => Val::Num(*n),
        LuaValue::String(s) => Val::Str(s.as_bytes().to_vec()),
        LuaValue::Table(t) if depth < 16 => table_to_val(t, depth),
        LuaValue::Table(_) => Val::str("<too deep>"),
        other => Val::str(&format!("<{}>", other.type_name())),
    }
}

fn table_to_val(t: &Table, depth: usize) -> Val {
    let mut num_keys: Vec<(i64, Val)> = Vec::new();
    let mut str_keys: Vec<(String, Val)> = Vec::new();
    let mut declared_n: Option<i64> = None;
    for (k, v) in t.pairs::<LuaValue, LuaValue>().flatten() {
        let val = from_lua_depth(&v, depth + 1);
        match &k {
            LuaValue::Integer(i) => num_keys.push((*i, val)),
            LuaValue::Number(n) if n.fract() == 0.0 && *n >= 1.0 && *n < 1e12 => {
                num_keys.push((*n as i64, val))
            }
            LuaValue::String(s) => {
                let key = s.to_string_lossy().to_string();
                if key == "n" || key == "__n" {
                    if let Val::Num(n) = val {
                        declared_n = Some(n as i64);
                        continue;
                    }
                }
                str_keys.push((key, val));
            }
            other => str_keys.push((Val::from_lua(other).describe().to_string(), val)),
        }
    }
    if str_keys.is_empty() {
        num_keys.sort_by_key(|(i, _)| *i);
        let len = declared_n
            .unwrap_or(0)
            .max(num_keys.last().map_or(0, |(i, _)| *i));
        let contiguous = num_keys.iter().all(|(i, _)| *i >= 1 && *i <= len);
        if contiguous && len <= 100_000 {
            let mut out = vec![Val::Nil; len as usize];
            for (i, v) in num_keys {
                out[(i - 1) as usize] = v;
            }
            return Val::Arr(out);
        }
    }
    let mut m: Vec<(String, Val)> = num_keys
        .into_iter()
        .map(|(i, v)| (i.to_string(), v))
        .collect();
    m.extend(str_keys);
    if let Some(n) = declared_n {
        m.push(("n".into(), Val::Num(n as f64)));
    }
    m.sort_by(|a, b| a.0.cmp(&b.0));
    Val::Map(m)
}

impl Serialize for Val {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Val::Nil => s.serialize_unit(),
            Val::Bool(b) => s.serialize_bool(*b),
            Val::Num(n) if n.is_finite() => s.serialize_f64(*n),
            Val::Num(n) => {
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("$num", &describe_num(*n))?;
                m.end()
            }
            Val::Str(b) => match std::str::from_utf8(b) {
                Ok(text) => s.serialize_str(text),
                Err(_) => {
                    let mut m = s.serialize_map(Some(1))?;
                    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
                    m.serialize_entry("$bytes", &hex)?;
                    m.end()
                }
            },
            Val::Arr(a) => {
                let mut q = s.serialize_seq(Some(a.len()))?;
                for v in a {
                    q.serialize_element(v)?;
                }
                q.end()
            }
            Val::Map(entries) => {
                let mut m = s.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    m.serialize_entry(k, v)?;
                }
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Val {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let j = serde_json::Value::deserialize(d)?;
        from_json(&j).map_err(de::Error::custom)
    }
}

pub fn from_json(j: &serde_json::Value) -> Result<Val, String> {
    use serde_json::Value as J;
    Ok(match j {
        J::Null => Val::Nil,
        J::Bool(b) => Val::Bool(*b),
        J::Number(n) => Val::Num(n.as_f64().unwrap_or(0.0)),
        J::String(s) => Val::Str(s.as_bytes().to_vec()),
        J::Array(a) => Val::Arr(a.iter().map(from_json).collect::<Result<_, _>>()?),
        J::Object(o) => {
            if o.len() == 1 {
                if let Some(J::String(n)) = o.get("$num") {
                    return Ok(Val::Num(match n.as_str() {
                        "NaN" => f64::NAN,
                        "inf" => f64::INFINITY,
                        "-inf" => f64::NEG_INFINITY,
                        other => other.parse().map_err(|_| format!("bad $num {other:?}"))?,
                    }));
                }
                if let Some(J::String(h)) = o.get("$bytes") {
                    let bytes = (0..h.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(h.get(i..i + 2).unwrap_or("00"), 16))
                        .collect::<Result<Vec<u8>, _>>()
                        .map_err(|e| e.to_string())?;
                    return Ok(Val::Str(bytes));
                }
            }
            Val::Map(
                o.iter()
                    .map(|(k, v)| Ok((k.clone(), from_json(v)?)))
                    .collect::<Result<_, String>>()?,
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_round_trip_keeps_nan_inf_and_bytes() {
        let v = Val::Arr(vec![
            Val::Num(f64::NAN),
            Val::Num(f64::NEG_INFINITY),
            Val::Str(vec![0xff, 0xfe]),
            Val::map([("seq", Val::Num(3.0))]),
        ]);
        let text = serde_json::to_string(&v).unwrap();
        let back: Val = serde_json::from_str(&text).unwrap();
        match &back {
            Val::Arr(a) => {
                assert!(a[0].as_f64().unwrap().is_nan());
                assert_eq!(a[1], Val::Num(f64::NEG_INFINITY));
                assert_eq!(a[2], Val::Str(vec![0xff, 0xfe]));
                assert_eq!(a[3].get("seq"), Some(&Val::Num(3.0)));
            }
            _ => panic!("not an array"),
        }
    }
}
