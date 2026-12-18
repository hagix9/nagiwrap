//! Strict JSON for untrusted input (export files, DB bundles and the
//! documents inside them): the nesting depth is checked before parsing,
//! and an object that names the same key twice is refused (P1a-NB01:
//! `serde_json::Value` keeps the last of duplicate keys, which would let a
//! file say two different things). Error messages never quote the input.

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Value};

/// Nesting depth of a JSON text, computed before parsing (strings skipped).
pub fn depth(text: &str, max_depth: usize) -> Result<usize, String> {
    let (mut d, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for c in text.chars() {
        if in_str {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' | '[' => {
                d += 1;
                max = max.max(d);
                if d > max_depth {
                    return Err("nesting too deep".into());
                }
            }
            '}' | ']' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    Ok(max)
}

/// A JSON value whose objects never contain the same key twice. Nested
/// objects are checked too.
struct NoDup(Value);

impl<'de> Deserialize<'de> for NoDup {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoDupVisitor)
    }
}

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = NoDup;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<NoDup, E> {
        Ok(NoDup(Value::Bool(v)))
    }
    fn visit_i64<E>(self, v: i64) -> Result<NoDup, E> {
        Ok(NoDup(json!(v)))
    }
    fn visit_u64<E>(self, v: u64) -> Result<NoDup, E> {
        Ok(NoDup(json!(v)))
    }
    fn visit_f64<E>(self, v: f64) -> Result<NoDup, E> {
        Ok(NoDup(json!(v)))
    }
    fn visit_str<E>(self, v: &str) -> Result<NoDup, E> {
        Ok(NoDup(Value::String(v.to_string())))
    }
    fn visit_string<E>(self, v: String) -> Result<NoDup, E> {
        Ok(NoDup(Value::String(v)))
    }
    fn visit_unit<E>(self) -> Result<NoDup, E> {
        Ok(NoDup(Value::Null))
    }
    fn visit_none<E>(self) -> Result<NoDup, E> {
        Ok(NoDup(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoDup, A::Error> {
        let mut v = Vec::new();
        while let Some(NoDup(x)) = seq.next_element()? {
            v.push(x);
        }
        Ok(NoDup(Value::Array(v)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoDup, A::Error> {
        let mut m = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let NoDup(v) = map.next_value()?;
            if m.insert(k, v).is_some() {
                return Err(A::Error::custom("duplicate key"));
            }
        }
        Ok(NoDup(Value::Object(m)))
    }
}

/// Parse `text` strictly: depth at most `max_depth`, no duplicate keys.
pub fn parse(text: &str, max_depth: usize) -> Result<Value, String> {
    depth(text, max_depth)?;
    serde_json::from_str::<NoDup>(text)
        .map(|v| v.0)
        .map_err(|e| {
            if e.to_string().starts_with("duplicate key") {
                "duplicate key in JSON object".to_string()
            } else {
                "not valid JSON".to_string()
            }
        })
}

/// The object `v` with exactly the fields `keys` (no unknown field, no
/// missing field).
pub fn obj<'a>(v: &'a Value, what: &str, keys: &[&str]) -> Result<&'a Map<String, Value>, String> {
    let m = v.as_object().ok_or(format!("{}: not an object", what))?;
    for k in m.keys() {
        if !keys.contains(&k.as_str()) {
            return Err(format!("{}: unknown field", what));
        }
    }
    for k in keys {
        if !m.contains_key(*k) {
            return Err(format!("{}: missing field {}", what, k));
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict() {
        assert!(parse("{\"a\":1,\"a\":2}", 4)
            .unwrap_err()
            .contains("duplicate"));
        assert!(parse("{\"a\":{\"b\":1,\"b\":1}}", 4).is_err());
        assert!(parse("[[[[1]]]]", 3).unwrap_err().contains("deep"));
        assert!(parse("{\"a\":\"[[[[[[\"}", 2).is_ok());
        assert!(parse("{", 2).is_err());
        let v = json!({"x": 1, "y": 2});
        assert!(obj(&v, "t", &["x", "y"]).is_ok());
        assert!(obj(&v, "t", &["x"]).is_err());
        assert!(obj(&v, "t", &["x", "y", "z"]).is_err());
    }
}
