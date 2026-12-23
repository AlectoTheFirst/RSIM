//! Peer router IDs from fresh neighbour details. IOS-XE and IOS-XR
//! use text blocks, NX-OS and VyOS use the JSON neighbour tables.
//!
//! A neighbour block starts with `BGP neighbor is <address>`, with
//! `vrf <name>` on the same line for a VRF other than the default VRF. The
//! router ID of the peer is on the line with `remote router ID <address>`.
//! A block with no such line, or with the router ID 0.0.0.0, gives no
//! router ID. A neighbour with more than one block keeps the router ID of
//! its first block.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::bgp::{Answer, SessionSections};
use crate::bgp_peers::DEFAULT_VRF;

/// The section of the neighbour detail.
pub const NEIGHBORS: &str = "bgp_neighbors";
/// The section of the neighbour detail of the VRFs of IOS-XR.
pub const VRF_NEIGHBORS: &str = "bgp_vrf_neighbors";

/// The router ID of each neighbour by VRF and address.
pub type RouterIds = BTreeMap<(String, IpAddr), Ipv4Addr>;

/// The router IDs of the neighbours of a device of `vendor` from its
/// session sections.
pub fn router_ids(vendor: &str, s: &SessionSections) -> RouterIds {
    let mut out = RouterIds::new();
    for name in [NEIGHBORS, VRF_NEIGHBORS] {
        let Some(Answer::Fresh(bytes, _)) = s.get(name).map(crate::bgp::Collected::answer) else {
            continue;
        };
        match vendor {
            "iosxe" | "iosxr" => read_text(&String::from_utf8_lossy(bytes), &mut out),
            "nxos" | "vyos" if name == NEIGHBORS => {
                if let Ok(value) = serde_json::from_slice(bytes) {
                    read_json(&value, vendor, &mut out);
                }
            }
            _ => {}
        }
    }
    out
}

fn read_json(value: &serde_json::Value, vendor: &str, out: &mut RouterIds) {
    use serde_json::Value;
    let mut add = |vrf: &str, peer: &str, id: &Value| {
        if let Ok(addr) = peer.parse::<IpAddr>()
            && let Some(id) = id.as_str().and_then(|s| s.parse::<Ipv4Addr>().ok())
            && !id.is_unspecified()
        {
            out.entry((vrf.to_string(), addr)).or_insert(id);
        }
    };
    if vendor == "nxos" {
        let rows = &value["TABLE_neighbor"]["ROW_neighbor"];
        let entries = rows
            .as_array()
            .map_or_else(|| std::slice::from_ref(rows), Vec::as_slice);
        for row in entries {
            if let Some(peer) = row["neighbor"]
                .as_str()
                .or_else(|| row["ipv6neighbor"].as_str())
                && let Some(vrf) = row["vrf"].as_str()
            {
                add(vrf, peer, &row["remote-id"]);
            }
        }
        return;
    }
    // FRR's "vrf all" command nests peers under the VRF name.
    for (vrf, peers) in value.as_object().into_iter().flatten() {
        for (addr, peer) in peers.as_object().into_iter().flatten() {
            add(vrf, addr, &peer["remoteRouterId"]);
        }
    }
}

/// The word after the first word of `words` that is `word` in any case,
/// with the commas at its end trimmed.
fn after<'a>(words: &[&'a str], word: &str) -> Option<&'a str> {
    let i = words.iter().position(|w| w.eq_ignore_ascii_case(word))?;
    words.get(i + 1).map(|w| w.trim_end_matches(','))
}

/// Adds the router IDs of the neighbour blocks of `text` to `out`.
pub fn read_text(text: &str, out: &mut RouterIds) {
    let mut key: Option<(String, IpAddr)> = None;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let lower: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
        if lower.len() >= 4 && lower[0] == "bgp" && lower[1] == "neighbor" && lower[2] == "is" {
            key = words[3]
                .trim_end_matches(',')
                .parse::<IpAddr>()
                .ok()
                .map(|a| {
                    let vrf = after(&words[4..], "vrf").unwrap_or(DEFAULT_VRF);
                    let vrf = if vrf.eq_ignore_ascii_case(DEFAULT_VRF) {
                        DEFAULT_VRF
                    } else {
                        vrf
                    };
                    (vrf.to_string(), a)
                });
            continue;
        }
        let Some(k) = &key else {
            continue;
        };
        let Some(i) = lower.windows(3).position(|w| {
            w[0] == "remote" && w[1] == "router" && w[2].trim_end_matches(':') == "id"
        }) else {
            continue;
        };
        let Some(rid) = words
            .get(i + 3)
            .and_then(|w| w.trim_end_matches(',').parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        if !rid.is_unspecified() {
            out.entry(k.clone()).or_insert(rid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_router_ids_of_nxos_and_vyos_come_from_the_json_neighbour_detail() {
        let nx = r#"{"TABLE_neighbor":{"ROW_neighbor":[
            {"vrf":"RED","neighbor":"192.0.2.1","remote-id":"198.51.100.1"},
            {"vrf":"RED","neighbor":"192.0.2.2","remote-id":"0.0.0.0"},
            {"vrf":"default","ipv6neighbor":"2001:db8::1","remote-id":"198.51.100.2"}
        ]}}"#;
        let frr = r#"{"RED":{"192.0.2.1":{"remoteRouterId":"198.51.100.1"},
            "192.0.2.2":{"localRouterId":"192.0.2.11"}},
            "default":{"2001:db8::1":{"remoteRouterId":"198.51.100.2"}}}"#;
        for (vendor, data) in [("nxos", nx), ("vyos", frr)] {
            let input = SessionSections::from([(
                NEIGHBORS.to_string(),
                crate::bgp::Collected::Fresh(data.as_bytes().to_vec(), "n/bgp_neighbors".into()),
            )]);
            let ids = router_ids(vendor, &input);
            assert_eq!(ids.len(), 2);
            assert_eq!(
                ids[&("RED".into(), "192.0.2.1".parse().unwrap())].to_string(),
                "198.51.100.1"
            );
            assert_eq!(
                ids[&("default".into(), "2001:db8::1".parse().unwrap())].to_string(),
                "198.51.100.2"
            );
        }
    }

    #[test]
    fn the_router_id_of_each_neighbour_block_is_read_by_vrf_and_address() {
        let text = "Mon Nov  2 08:00:00.000 UTC\n\
BGP neighbor is 192.0.2.1, vrf default,  remote AS 64496, external link\n  \
BGP version 4, remote router ID 198.51.100.1\n  BGP state = Established\n\n\
BGP neighbor is 192.0.2.5, vrf RED, remote AS 64497, external link\n \
Remote router ID 198.51.100.5\n\n\
BGP neighbor is 192.0.2.9\n  BGP version 4, remote router ID 0.0.0.0\n\n\
BGP neighbor is 192.0.2.1, vrf default\n  BGP version 4, remote router ID 198.51.100.99\n\n\
BGP neighbor is 2001:db8::1\n  BGP version 4, remote router ID 198.51.100.6\n";
        let mut out = RouterIds::new();
        read_text(text, &mut out);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let v4 = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            out,
            RouterIds::from([
                (("default".to_string(), ip("192.0.2.1")), v4("198.51.100.1")),
                (("RED".to_string(), ip("192.0.2.5")), v4("198.51.100.5")),
                (
                    ("default".to_string(), ip("2001:db8::1")),
                    v4("198.51.100.6")
                ),
            ])
        );
    }

    #[test]
    fn the_router_ids_of_ios_xr_come_from_the_section_of_the_default_vrf_and_of_the_vrfs() {
        use crate::bgp::Collected;
        let section = |text: &str| Collected::Fresh(text.as_bytes().to_vec(), "x1/s".to_string());
        let s = SessionSections::from([
            (
                NEIGHBORS.to_string(),
                section("BGP neighbor is 192.0.2.1\n Remote router ID 198.51.100.1\n"),
            ),
            (
                VRF_NEIGHBORS.to_string(),
                section("BGP neighbor is 192.0.2.5, vrf RED\n Remote router ID 198.51.100.5\n"),
            ),
        ]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let v4 = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let want = RouterIds::from([
            (("default".to_string(), ip("192.0.2.1")), v4("198.51.100.1")),
            (("RED".to_string(), ip("192.0.2.5")), v4("198.51.100.5")),
        ]);
        assert_eq!(router_ids("iosxr", &s), want);
        assert_eq!(router_ids("iosxe", &s).len(), 2);
        assert!(router_ids("nxos", &s).is_empty());
    }
}
