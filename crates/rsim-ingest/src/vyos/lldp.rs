//! The LLDP neighbours of a VyOS router: the section `lldp`, the answer of
//! `lldpcli -f json0 show neighbors details`.
//!
//! In the form `json0`, each element is a list of objects and each text
//! value is the member `value` of an object of such a list:
//! `{"lldp": [{"interface": [{"name": "eth1", "chassis": [{"id": [{"type":
//! "mac", "value": ...}], "name": [{"value": ...}]}], "port": [{"id":
//! [{"type": "ifname", "value": ...}]}]}]}]}`. The `json0` writer of
//! lldpd (`src/client/json_writer.c`, <https://github.com/lldpd/lldpd>) puts
//! each element in a list of one object, so an answer with no neighbour is
//! `{"lldp": [{}]}`. The form is not confirmed on a device.

use rsim_core::SourceSpan;
use serde_json::Value;

use crate::links::Neighbour;
use crate::nxos::state::{mac, neighbour_name};
use std::collections::BTreeMap;

/// The name of the section.
pub const SECTION: &str = "lldp";

/// The first object of the list `key` of `v`. An absent key gives `None`.
fn first<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    match v.get(key) {
        None => Ok(None),
        Some(Value::Array(list)) => match list.first() {
            None => Ok(None),
            Some(x @ Value::Object(_)) => Ok(Some(x)),
            Some(_) => Err(format!("{key} is not a list of objects")),
        },
        Some(_) => Err(format!("{key} is not a list")),
    }
}

/// The text of the member `value` of the first object of the list `key`.
fn value<'a>(v: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    Ok(first(v, key)?.and_then(|x| x.get("value")?.as_str()))
}

/// The type and the value of the identifier `id` of `v`.
fn id(v: &Value) -> Result<(Option<&str>, Option<&str>), String> {
    let Some(x) = first(v, "id")? else {
        return Ok((None, None));
    };
    Ok((
        x.get("type").and_then(Value::as_str),
        x.get("value").and_then(Value::as_str),
    ))
}

/// The neighbour records of the section, each with the row span of its
/// index in the section, from 1. The local port is the member `name` of the
/// interface, the name is the chassis name, the remote port is the value of
/// the port identifier, and an identifier of the type `mac` gives the port
/// MAC or the chassis MAC. A section that is not one object with only the
/// list `lldp` of one object, an object of that list with a member other
/// than `interface`, an interface with no name or an empty name, and a
/// neighbour with no chassis id or no port id are not read. The chassis id
/// and the port id are mandatory TLVs of LLDP (IEEE 802.1AB).
pub fn read(bytes: &[u8], file: &str) -> Result<Vec<Neighbour>, String> {
    read_with_protocols(bytes, file, &mut BTreeMap::new())
}

/// lldpd reports legacy CDP in the same section as native LLDP. Keep the
/// actual wire protocol separate from the section name in the source span.
pub fn read_with_protocols(
    bytes: &[u8],
    file: &str,
    via: &mut BTreeMap<SourceSpan, &'static str>,
) -> Result<Vec<Neighbour>, String> {
    via.clear();
    let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    if let Some(k) = v.as_object().and_then(|o| o.keys().find(|k| *k != "lldp")) {
        return Err(format!("the answer has the member {k}"));
    }
    let Some(Value::Array(tops)) = v.get("lldp") else {
        return Err("no list lldp".into());
    };
    let [Value::Object(top)] = tops.as_slice() else {
        return Err(format!(
            "the list lldp has {} items, not 1 object",
            tops.len()
        ));
    };
    if let Some(k) = top.keys().find(|k| *k != "interface") {
        return Err(format!("the object of the list lldp has the member {k}"));
    }
    let mut out = Vec::new();
    let interfaces = match top.get("interface") {
        None => return Ok(out),
        Some(Value::Array(list)) => list,
        Some(_) => return Err("interface is not a list".into()),
    };
    for i in interfaces {
        let port = i
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or("an interface has no name")?;
        let chassis = first(i, "chassis")?.ok_or_else(|| format!("{port}: no chassis"))?;
        let (chassis_type, chassis_id) = id(chassis)?;
        let chassis_id = chassis_id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{port}: the chassis has no id"))?;
        let name = value(chassis, "name")?;
        let (port_type, port_id) =
            id(first(i, "port")?.ok_or_else(|| format!("{port}: no port"))?)?;
        let port_id = port_id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{port}: the port has no id"))?;
        let index = u32::try_from(out.len() + 1).unwrap_or(u32::MAX);
        let protocol = match i
            .get("via")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("cdp" | "cdpv1" | "cdpv2") => "cdp",
            Some("lldp") | None => "lldp",
            _ => return Err(format!("{port}: unsupported discovery protocol")),
        };
        let span = SourceSpan::row(file, index);
        via.insert(span.clone(), protocol);
        out.push(Neighbour {
            port: port.to_string(),
            name: name.and_then(neighbour_name),
            remote_port: Some(port_id.to_string()),
            chassis: (chassis_type == Some("mac"))
                .then_some(chassis_id)
                .and_then(mac),
            port_mac: (port_type == Some("mac")).then_some(port_id).and_then(mac),
            span,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_neighbour_gives_its_port_name_and_macs() {
        let answer = r#"{"lldp":[{"interface":[
            {"name":"eth1","via":"LLDP","rid":"1","age":"0 day, 01:02:03",
             "chassis":[{"id":[{"type":"mac","value":"00:00:5e:00:53:a0"}],"name":[{"value":"Core1.example.net"}]}],
             "port":[{"id":[{"type":"ifname","value":"Gi0/0/0/1"}],"ttl":[{"value":"120"}]}]},
            {"name":"eth2","chassis":[{"id":[{"type":"local","value":"x"}]}],
             "port":[{"id":[{"type":"mac","value":"00:00:5e:00:53:a1"}]}]}
        ]}]}"#;
        let n = read(answer.as_bytes(), "r1/lldp@b1").unwrap();
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].port, "eth1");
        assert_eq!(n[0].name.as_deref(), Some("core1.example.net"));
        assert_eq!(n[0].remote_port.as_deref(), Some("Gi0/0/0/1"));
        assert_eq!(n[0].chassis, mac("00:00:5e:00:53:a0"));
        assert_eq!(n[0].port_mac, None);
        assert_eq!(n[0].span, SourceSpan::row("r1/lldp@b1", 1));
        assert_eq!(n[1].name, None);
        assert_eq!(n[1].chassis, None);
        assert_eq!(n[1].port_mac, mac("00:00:5e:00:53:a1"));
    }

    fn an_answer_with_no_neighbour_has_no_record() {
        assert_eq!(read(br#"{"lldp":[{}]}"#, "f").unwrap(), Vec::new());
    }

    fn an_answer_of_another_shape_is_not_read() {
        // The form `json` gives an object of interfaces by name.
        assert!(read(br#"{"lldp":{"interface":{"eth1":{}}}}"#, "f").is_err());
        assert!(read(br#"{"lldp":[{"interface":{"eth1":{}}}]}"#, "f").is_err());
        assert!(read(br#"{"lldp":[{"interface":[{"via":"LLDP"}]}]}"#, "f").is_err());
        assert!(read(b"lldpcli: unable to connect", "f").is_err());
    }

    #[test]
    fn an_answer_whose_schema_drifted_is_not_read() {
        crate::cases::check!(
            an_answer_whose_schema_drifted_is_not_read_case,
            an_answer_with_no_neighbour_has_no_record,
            an_answer_of_another_shape_is_not_read,
        );
    }

    fn an_answer_whose_schema_drifted_is_not_read_case() {
        for answer in [
            // 2 objects in the list lldp.
            r#"{"lldp":[{},{}]}"#,
            // An empty list lldp.
            r#"{"lldp":[]}"#,
            // Another key than interface.
            r#"{"lldp":[{"interfaces":[{"name":"eth1"}]}]}"#,
            // A neighbour with no chassis and no port.
            r#"{"lldp":[{"interface":[{"name":"eth1","via":"LLDP"}]}]}"#,
            // A neighbour with no port.
            r#"{"lldp":[{"interface":[{"name":"eth1",
                "chassis":[{"id":[{"type":"mac","value":"00:00:5e:00:53:a0"}]}]}]}]}"#,
            // A neighbour with no chassis.
            r#"{"lldp":[{"interface":[{"name":"eth1",
                "port":[{"id":[{"type":"ifname","value":"eth0"}]}]}]}]}"#,
            // Another key than lldp in the root object.
            r#"{"lldp":[{}],"version":"1"}"#,
            // An empty interface name.
            r#"{"lldp":[{"interface":[{"name":"",
                "chassis":[{"id":[{"type":"mac","value":"00:00:5e:00:53:a0"}]}],
                "port":[{"id":[{"type":"ifname","value":"eth0"}]}]}]}]}"#,
            // An empty chassis and an empty port.
            r#"{"lldp":[{"interface":[{"name":"eth1","chassis":[{}],"port":[{}]}]}]}"#,
            // An empty port.
            r#"{"lldp":[{"interface":[{"name":"eth1",
                "chassis":[{"id":[{"type":"mac","value":"00:00:5e:00:53:a0"}]}],
                "port":[{}]}]}]}"#,
            // An empty chassis.
            r#"{"lldp":[{"interface":[{"name":"eth1","chassis":[{}],
                "port":[{"id":[{"type":"ifname","value":"eth0"}]}]}]}]}"#,
        ] {
            assert!(read(answer.as_bytes(), "f").is_err(), "{answer}");
        }
    }
}
