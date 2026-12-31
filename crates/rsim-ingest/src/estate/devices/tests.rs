//! Decoder entries, record eligibility and invalidation through full assembly.
use super::*;
use iosxr::state::{Rib, decode_counts};
use rsim_routing::ospf::Version;

fn sections(device: &str, rows: &[(&str, &str)]) -> Sections {
    rows.iter()
        .map(|(key, text)| {
            (
                key.to_string(),
                (text.as_bytes().to_vec(), format!("{device}/{key}")),
            )
        })
        .collect()
}

fn xe(repaired: bool) -> Input {
    let tail = if repaired {
        "\n      [1/0] via 192.0.2.1, Gi0/0/1"
    } else {
        ""
    };
    Input::Iosxe {
        name: "xe".into(),
        file: "xe/config".into(),
        config: b"hostname xe\ninterface GigabitEthernet0/0/1\n no shutdown\n".to_vec(),
        collected: Collected::default(),
        sections: sections(
            "xe",
            &[
                (
                    "rib",
                    &format!(
                        "Routing Table: BLUE\nGateway of last resort is not set\nS    198.51.100.0/24{tail}"
                    ),
                ),
                (
                    "rib_global",
                    "Gateway of last resort is 198.51.100.5 to network 0.0.0.0\n\nS*    0.0.0.0/0 [1/0] via 198.51.100.5\n",
                ),
                (
                    "rib_ipv6",
                    "IPv6 Routing Table - BLUE - 1 entries\nS   2001:DB8:9::/48 [5/0]\n     via Null0, directly connected\n",
                ),
                (
                    "rib_ipv6_global",
                    "IPv6 Routing Table - default - 1 entries\nS   2001:DB8:200::/48 [1/0]\n     via FE80::1, GigabitEthernet0/0/1\n",
                ),
            ],
        ),
    }
}

fn xr() -> Input {
    Input::Iosxr {
        name: "xr".into(),
        file: "xr/config".into(),
        config:
            b"hostname xr\ninterface Bundle-Ether10\n ipv4 address 198.51.100.1 255.255.255.252\n"
                .to_vec(),
        collected: Collected::default(),
        sections: sections(
            "xr",
            &[
                ("rib", include_str!("../../../tests/fixtures/iosxr/rib.txt")),
                (
                    "rib_ipv6",
                    "VRF: RED\nB    2001:db8:200::/48\n      [20/0] via fe80::200:5eff:fe00:5311, 1d00h, Bundle-Ether10\n",
                ),
            ],
        ),
    }
}

fn records(p: &Parsed) -> &Rib {
    let state = match &p.config {
        ParsedConfig::Iosxr(_, st) => st,
        ParsedConfig::Iosxe(_, st) => &st.l3,
        _ => unreachable!(),
    };
    state.rib.as_ref().unwrap().as_ref().unwrap()
}

fn expected(xe: bool, xr: bool) -> decode_counts::Counts {
    let mut counts = decode_counts::Counts::new();
    if xe {
        for name in ["rib", "rib_global", "rib_ipv6", "rib_ipv6_global"] {
            counts.insert(
                (iosxe::profile::PLATFORM.to_string(), format!("xe/{name}")),
                1,
            );
        }
    }
    if xr {
        for name in ["rib", "rib_ipv6"] {
            counts.insert(
                (iosxr::profile::PLATFORM.to_string(), format!("xr/{name}")),
                1,
            );
        }
    }
    counts
}

fn build(inputs: Vec<Input>, base: Option<&Estate>) -> (Estate, decode_counts::Counts) {
    let reuse = Reuse {
        keep: true,
        covered: base.map(|e| Arc::new(e.covered.clone())),
        parsed: base.map(|e| Arc::new(e.parsed.clone())),
        summaries: base.map(|e| Arc::new(e.summaries.clone())),
        ..Default::default()
    };
    decode_counts::count(|| {
        assemble_pass(
            inputs,
            &BTreeMap::new(),
            Plan::Base(BTreeSet::new()),
            &Patches::new(),
            reuse,
        )
        .0
    })
}

#[test]
fn one_route_decode_per_profile_and_section_feeds_all_projections() {
    let (base, counts) = build(vec![xe(false), xr()], None);
    assert_eq!(counts, expected(true, true));
    let initial = &base.parsed["xe"].1;
    let r = records(initial);
    assert!(initial.defaults.contains(&("default".into(), Version::V2)));
    assert_eq!(r.unread.len(), 1);
    let gap = &r.unread[0];
    assert_eq!(gap.vrf.as_deref(), Some("BLUE"));
    assert_eq!(gap.prefix, Some("198.51.100.0/24".parse().unwrap()));
    assert_eq!(gap.span, SourceSpan::line("xe/rib", 3));
    for (vrf, prefix, file) in [
        ("BLUE", "2001:db8:9::/48", "xe/rib_ipv6"),
        ("default", "2001:db8:200::/48", "xe/rib_ipv6_global"),
        ("default", "0.0.0.0/0", "xe/rib_global"),
    ] {
        assert!(
            r.paths.iter().any(|p| p.vrf == vrf
                && p.prefix == prefix.parse().unwrap()
                && p.span.file.as_ref() == file),
            "{r:?}"
        );
    }
    let xr_parse = &base.parsed["xr"].1;
    for (vrf, prefix, file) in [
        ("RED", "2001:db8:200::/48", "xr/rib_ipv6"),
        ("default", "198.51.100.32/27", "xr/rib"),
    ] {
        let path = records(xr_parse)
            .paths
            .iter()
            .find(|p| p.vrf == vrf && p.prefix == prefix.parse().unwrap())
            .unwrap();
        assert_eq!(path.span.file.as_ref(), file);
        let bgp = xr_parse
            .collected_bgp
            .iter()
            .find(|b| b.vrf == vrf && b.prefix == path.prefix)
            .unwrap();
        assert!(bgp.spans.contains(&path.span));
        assert_eq!(bgp.next_hops, [path.gateway.unwrap()]);
    }
    let (same, counts) = build(vec![xr(), xe(false)], Some(&base));
    assert!(counts.is_empty(), "{counts:?}");
    for d in ["xe", "xr"] {
        assert!(Arc::ptr_eq(&base.parsed[d].1, &same.parsed[d].1));
        assert!(same.reused.summaries.contains(d));
    }
    let (recovered, counts) = build(vec![xe(true), xr()], Some(&base));
    assert_eq!(counts, expected(true, false));
    assert_eq!(recovered.reused.parsed, BTreeSet::from(["xr".into()]));
    assert_eq!(recovered.reused.summaries, recovered.reused.parsed);
    let repaired = records(&recovered.parsed["xe"].1);
    assert!(repaired.unread.is_empty());
    assert!(
        repaired
            .paths
            .iter()
            .any(|p| p.vrf == "BLUE" && p.span == SourceSpan::new("xe/rib", 3, 4))
    );
    let (fresh, _) = build(vec![xe(true), xr()], None);
    assert_eq!(repaired, records(&fresh.parsed["xe"].1));
    assert_eq!(recovered.coverage, fresh.coverage);
    assert_eq!(recovered.unread_sections, fresh.unread_sections);
}

#[test]
fn coverage_rules_are_shared_per_profile_without_sharing_device_observations() {
    let vyos = |name: &str, with_routes: bool| Input::Vyos {
        name: name.into(),
        file: format!("{name}/config"),
        config: br#"{"interfaces":{"ethernet":{"eth0":{"address":["192.0.2.1/24"]}}}}"#.to_vec(),
        collected: Collected {
            route_vrfs: with_routes
                .then(|| "default".to_string())
                .into_iter()
                .collect(),
            ..Default::default()
        },
    };
    let mut inputs = vec![vyos("a", false), vyos("b", false), vyos("c", true)];
    for mut input in [xe(true), xr()] {
        inputs.push(input.clone());
        match &mut input {
            Input::Iosxe { name, file, .. } | Input::Iosxr { name, file, .. } => {
                name.push('2');
                *file = format!("{name}/config");
            }
            _ => unreachable!(),
        }
        inputs.push(input);
    }
    let path = [
        "protocols",
        "bgp",
        "address-family",
        "ipv4-unicast",
        "redistribute",
    ];
    for _ in 0..2 {
        let (estate, _) = build(inputs.clone(), None);
        let parsed = |d: &str| &estate.parsed[d].1;
        assert_eq!(parsed("a").table.state(&path), crate::State::Unhandled);
        assert_eq!(parsed("c").table.state(&path), crate::State::Irrelevant);
        for (one, other) in [("a", "b"), ("xe", "xe2"), ("xr", "xr2")] {
            assert_ne!(parsed(one).name, parsed(other).name);
            assert!(
                Arc::ptr_eq(&parsed(one).table, &parsed(other).table),
                "{one}"
            );
        }
        for (a, b) in [("a", "c"), ("a", "xe"), ("xe", "xr")] {
            assert!(!Arc::ptr_eq(&parsed(a).table, &parsed(b).table));
        }
        inputs.reverse();
    }
}

#[test]
fn changed_config_cannot_reuse_coverage_by_name() {
    let (base, _) = build(vec![xe(true)], None);
    let mut changed = xe(true);
    let Input::Iosxe { config, .. } = &mut changed else {
        unreachable!()
    };
    config.extend_from_slice(b"unsupported-new-stanza\n");
    let (held, counts) = build(vec![changed.clone()], Some(&base));
    let (fresh, _) = build(vec![changed], None);
    assert_eq!(counts, expected(true, false));
    assert!(held.reused.parsed.is_empty());
    assert!(held.reused.summaries.is_empty());
    assert_ne!(base.coverage, fresh.coverage);
    assert_eq!(held.coverage, fresh.coverage);
    assert_eq!(held.unread, fresh.unread);
}
