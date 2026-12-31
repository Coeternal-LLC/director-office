use std::fmt;

use anyhow::Result;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

struct StrictValue;

impl<'de> DeserializeSeed<'de> for StrictValue {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValue {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        // Go decodes numbers as binary64. Keep exact small integers convenient for callers.
        if value.unsigned_abs() <= (1 << 53) {
            Ok(value.into())
        } else {
            self.visit_f64(value as f64)
        }
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        if value <= (1 << 53) {
            Ok(value.into())
        } else {
            self.visit_f64(value as f64)
        }
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("jcs: non-finite number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut result = Vec::new();
        while let Some(value) = seq.next_element_seed(StrictValue)? {
            result.push(value);
        }
        Ok(result.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut result = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if result.contains_key(&key) {
                return Err(de::Error::custom(format!("jcs: duplicate key {key:?}")));
            }
            result.insert(key, map.next_value_seed(StrictValue)?);
        }
        Ok(result.into())
    }
}

pub fn decode(input: &[u8]) -> Result<Value> {
    let input = String::from_utf8_lossy(input);
    let mut decoder = serde_json::Deserializer::from_str(&input);
    let value = StrictValue.deserialize(&mut decoder)?;
    decoder.end()?;
    Ok(value)
}

pub fn encode(value: &Value) -> Result<Vec<u8>> {
    Ok(serde_json_canonicalizer::to_vec(value)?)
}

pub fn text(value: &Value) -> Result<String> {
    Ok(serde_json_canonicalizer::to_string(value)?)
}

pub fn hash(value: &Value) -> Result<String> {
    Ok(sha256(&encode(value)?))
}

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_html_escaping_and_rejects() {
        assert_eq!(
            text(&serde_json::json!({"a":"<&>\u{2028}", "b":1,"c":0.1})).unwrap(),
            "{\"a\":\"<&>\u{2028}\",\"b\":1,\"c\":0.1}"
        );
        for bad in [r#"{"a":1,"a":2}"#, r#"{"a":1} x"#, "[1,"] {
            assert!(decode(bad.as_bytes()).is_err());
        }
    }
}
