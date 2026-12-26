//! Signed JSON input must have a single interpretation at every depth.
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

struct Unique(Value);
struct Json;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Json)
    }
}
impl<'de> Visitor<'de> for Json {
    type Value = Unique;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unambiguous JSON")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
        let mut object = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if object.contains_key(&k) {
                return Err(A::Error::custom("duplicate key"));
            }
            object.insert(k, a.next_value::<Unique>()?.0);
        }
        Ok(Unique(Value::Object(object)))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
        let mut items = Vec::new();
        while let Some(v) = a.next_element::<Unique>()? {
            items.push(v.0);
        }
        Ok(Unique(Value::Array(items)))
    }
    fn visit_unit<E: Error>(self) -> Result<Unique, E> {
        Ok(Unique(Value::Null))
    }
    fn visit_bool<E: Error>(self, v: bool) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_str<E: Error>(self, v: &str) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_u64<E: Error>(self, v: u64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_i64<E: Error>(self, v: i64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
}

pub(crate) fn object(bytes: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Unique>(bytes).ok()?.0 {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ambiguous_members_fail_at_every_level() {
        assert!(object(br#"{"iss":"a","i\u0073s":"b"}"#).is_none());
        assert!(object(br#"{"realms":[{"roles":[],"roles":["ops"]}]}"#).is_none());
        assert!(object(br#"{"realms":[{"roles":[]}]}"#).is_some());
    }
}
