// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Strict JSON: parsing that refuses anything ambiguous, and a canonical writer.
//!
//! * Parsing keeps object members in order and refuses duplicate keys (two
//!   parsers could otherwise disagree on which one counts). Numbers keep their
//!   kind: an integer is never confused with `1.0`, and `true` is never a number.
//!   Nesting is bounded by `serde_json`'s recursion limit.
//! * Writing produces exactly what Python's `json.dumps(..., separators=(",", ":"))`
//!   produces (ASCII only, the same escapes), optionally with sorted keys. Signed
//!   data (`store.json`) depends on it byte for byte, so files written by earlier
//!   versions of Chatty keep verifying.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// An integer as written (no fraction, no exponent), if it fits in 64 bits.
    Int(i128),
    /// Any other number: never accepted where an integer is expected.
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError(pub String);

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonError {}

/// Parse UTF-8 JSON strictly (no duplicate keys, no NaN, no trailing data).
pub fn parse(raw: &[u8]) -> Result<Value, JsonError> {
    serde_json::from_slice::<Value>(raw).map_err(|e| JsonError(format!("malformed JSON ({e})")))
}

impl Value {
    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(members) => Some(members),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn get<'a>(&'a self, key: &str) -> Option<&'a Value> {
        self.as_object()?.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// The members of an object with these keys, in this order: a builder for writing.
    pub fn object<I, K>(members: I) -> Value
    where
        I: IntoIterator<Item = (K, Value)>,
        K: Into<String>,
    {
        Value::Object(members.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    pub fn str(text: impl Into<String>) -> Value {
        Value::Str(text.into())
    }

    pub fn int(n: impl Into<i128>) -> Value {
        Value::Int(n.into())
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Int(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Int(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Value::Float(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::Str(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::Str(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<Value>()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut members: Vec<(String, Value)> = Vec::new();
        // Duplicate keys are found with a hash set, not by scanning `members`:
        // scanning made an object of n keys cost n²/2 comparisons, and a relay
        // parses a stranger's first frame before login. The standard hasher is
        // keyed at random, so keys cannot be chosen to collide either.
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate key"));
            }
            let value = map.next_value::<Value>()?;
            members.push((key, value));
        }
        Ok(Value::Object(members))
    }
}

/// Python's `json.dumps(value, separators=(",", ":"), sort_keys=sort)`, byte for byte.
/// Floats are refused: Chatty never writes them, and their text form is not canonical.
pub fn dumps(value: &Value, sort_keys: bool) -> Result<String, JsonError> {
    let mut out = String::new();
    write_value(&mut out, value, sort_keys, None, 0)?;
    Ok(out)
}

/// Python's `json.dumps(value, indent=2)`: for files people may read.
pub fn dumps_pretty(value: &Value) -> Result<String, JsonError> {
    let mut out = String::new();
    write_value(&mut out, value, false, Some(2), 0)?;
    Ok(out)
}

fn write_value(out: &mut String, value: &Value, sort: bool, indent: Option<usize>, depth: usize) -> Result<(), JsonError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::Float(_) => return Err(JsonError("floats are not written".into())),
        Value::Str(s) => write_str(out, s),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, indent, depth + 1);
                write_value(out, item, sort, indent, depth + 1)?;
            }
            newline(out, indent, depth);
            out.push(']');
        }
        Value::Object(members) => {
            if members.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            let mut ordered: Vec<&(String, Value)> = members.iter().collect();
            if sort {
                // UTF-8 byte order is code point order, which is how Python sorts str.
                ordered.sort_by(|a, b| a.0.cmp(&b.0));
            }
            out.push('{');
            for (i, (key, item)) in ordered.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, indent, depth + 1);
                write_str(out, key);
                out.push(':');
                if indent.is_some() {
                    out.push(' ');
                }
                write_value(out, item, sort, indent, depth + 1)?;
            }
            newline(out, indent, depth);
            out.push('}');
        }
    }
    Ok(())
}

fn newline(out: &mut String, indent: Option<usize>, depth: usize) {
    if let Some(width) = indent {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', width * depth));
    }
}

/// A JSON string as Python writes it with ``ensure_ascii=True``.
fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_are_refused() {
        assert!(parse(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse(br#"{"a":{"b":1,"b":1}}"#).is_err());
        assert!(parse(br#"{"a":1,"b":2}"#).is_ok());
    }

    #[test]
    fn many_keys_cost_linear_time() {
        // Scanning for duplicates made this n²/2 = 2·10^10 comparisons: minutes.
        let keys = 200_000;
        let mut text = String::from("{");
        for i in 0..keys {
            text.push_str(&format!("\"{i:x}\":0,"));
        }
        let unique = format!("{}}}", text.trim_end_matches(','));
        let start = std::time::Instant::now();
        assert_eq!(parse(unique.as_bytes()).unwrap().as_object().unwrap().len(), keys);
        // The last key repeats the first: still found.
        let repeated = format!("{text}\"0\":1}}");
        assert!(parse(repeated.as_bytes()).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "{:?}", start.elapsed());
    }

    #[test]
    fn numbers_keep_their_kind() {
        assert_eq!(parse(b"1").unwrap(), Value::Int(1));
        assert!(matches!(parse(b"1.0").unwrap(), Value::Float(_)));
        assert!(matches!(parse(b"1e2").unwrap(), Value::Float(_)));
        assert_eq!(parse(b"true").unwrap(), Value::Bool(true));
        assert!(parse(b"NaN").is_err());
        assert!(parse(b"Infinity").is_err());
    }

    #[test]
    fn garbage_and_trailing_data_are_refused() {
        for bad in [&b""[..], b"{", b"{} {}", b"\xef\xbb\xbf{}", b"\xff", b"[1,]"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn deep_nesting_is_refused_not_a_crash() {
        let deep = "[".repeat(100_000) + &"]".repeat(100_000);
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn writes_like_python() {
        let v = Value::object([
            ("b", Value::Array(vec![Value::int(1), Value::Null, Value::Bool(false)])),
            ("a", Value::str("é\"\\\n\u{1f600}\u{7f}")),
        ]);
        assert_eq!(dumps(&v, false).unwrap(), r#"{"b":[1,null,false],"a":"\u00e9\"\\\n\ud83d\ude00\u007f"}"#);
        assert_eq!(dumps(&v, true).unwrap(), r#"{"a":"\u00e9\"\\\n\ud83d\ude00\u007f","b":[1,null,false]}"#);
        assert_eq!(
            dumps_pretty(&Value::object([("x", Value::int(1)), ("y", Value::object::<[(&str, Value); 0], &str>([]))])).unwrap(),
            "{\n  \"x\": 1,\n  \"y\": {}\n}"
        );
        assert!(dumps(&Value::Float(1.0), false).is_err());
    }
}
