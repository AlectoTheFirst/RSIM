//! Read only individual public WireGuard fields. The dump format contains secrets.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use rsim_store::transport::{Coverage, UdpSession, WIREGUARD, WIREGUARD_STATS, WireguardSnapshot};
use serde_json::{Value, json};

use super::{
    BoxFuture, Class, Format, PATH, RawSection, SectionSpec, Timeouts, TransportError,
    fetch_sections, spec,
};

const FIELDS: [&str; 6] = [
    "listen-port",
    "endpoints",
    "allowed-ips",
    "persistent-keepalive",
    "latest-handshakes",
    "transfer",
];

fn section(name: &'static str, command: &str) -> SectionSpec {
    SectionSpec {
        optional: true,
        ..spec(name, command, Class::Observation, Format::Json, &[], &[])
    }
}

fn tuple(line: &str) -> Option<UdpSession> {
    let mut words = line.split_whitespace();
    if words.next()? != "udp" || words.next()? != "17" {
        return None;
    }
    words.next()?.parse::<u32>().ok()?;
    let mut pair = || {
        let src: IpAddr = words.next()?.strip_prefix("src=")?.parse().ok()?;
        let dst: IpAddr = words.next()?.strip_prefix("dst=")?.parse().ok()?;
        let sport = words.next()?.strip_prefix("sport=")?.parse().ok()?;
        let dport = words.next()?.strip_prefix("dport=")?.parse().ok()?;
        Some([SocketAddr::new(src, sport), SocketAddr::new(dst, dport)])
    };
    Some(UdpSession {
        original: pair()?,
        reply: pair()?,
        seen_reply: line.split_whitespace().any(|w| w == "[ASSURED]"),
    })
}

fn parse_sessions(bytes: &[u8]) -> Option<Vec<UdpSession>> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let fields = line
                .split_whitespace()
                .filter(|w| {
                    !w.starts_with("packets=") && !w.starts_with("bytes=") && *w != "[UNREPLIED]"
                })
                .collect::<Vec<_>>();
            let mut row = tuple(&fields.join(" "))?;
            let reverse = line
                .split_whitespace()
                .skip_while(|word| !word.starts_with("src="))
                .skip(1)
                .skip_while(|word| !word.starts_with("src="));
            let replies = reverse
                .filter_map(|word| word.strip_prefix("packets="))
                .next()
                .map(str::parse::<u64>)
                .transpose()
                .ok()?;
            // The default conntrack output marks unreplied UDP even without accounting.
            row.seen_reply =
                !line.contains("[UNREPLIED]") && (row.seen_reply || replies != Some(0));
            Some(row)
        })
        .collect()
}

fn column(
    snapshot: &mut WireguardSnapshot,
    stats: &mut Value,
    field: &str,
    row: usize,
    line: &str,
) -> Option<()> {
    let mut words = line.split_whitespace();
    let name = words.next()?;
    let Some(iface) = snapshot.interfaces.get_mut(name) else {
        return Some(());
    };
    let key = words.next()?;
    if field == "listen-port" {
        let port = key.parse::<u16>().ok()?;
        if port == 0 || words.next().is_some() || iface.listen_port.is_some() {
            return None;
        }
        iface.listen_port = Some(port);
        return Some(());
    }
    if key.len() != 44
        || !key.ends_with('=')
        || !key[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return None;
    }
    let value = words.next()?;
    let peer = iface.peers.entry(key.to_string()).or_default();
    match field {
        "endpoints" => {
            let endpoint = if value == "(none)" {
                None
            } else {
                Some(value.parse().ok()?)
            };
            if !peer.endpoint_rows.iter().any(|(_, ep)| *ep == endpoint) {
                peer.endpoint_rows
                    .push((u32::try_from(row).ok()?, endpoint));
            }
        }
        "persistent-keepalive" => {
            peer.keepalive_seconds = Some(if value == "off" {
                0
            } else {
                value.parse().ok()?
            })
        }
        "allowed-ips" => {
            let mut ips = Vec::new();
            for item in std::iter::once(value).chain(words) {
                if item == "(none)" {
                    continue;
                }
                let (ip, len) = item.split_once('/')?;
                let ip: IpAddr = ip.parse().ok()?;
                let len = len.parse::<u8>().ok()?;
                if len > if ip.is_ipv4() { 32 } else { 128 } {
                    return None;
                }
                ips.push(format!("{ip}/{len}"));
            }
            ips.sort();
            ips.dedup();
            if !peer.allowed_rows.iter().any(|(_, list)| list == &ips) {
                peer.allowed_rows.push((u32::try_from(row).ok()?, ips));
            }
            return Some(());
        }
        "latest-handshakes" => stats[name][key]["handshake"] = json!(value.parse::<u64>().ok()?),
        "transfer" => {
            stats[name][key]["bytes"] = json!([
                value.parse::<u64>().ok()?,
                words.next()?.parse::<u64>().ok()?
            ])
        }
        _ => return None,
    }
    words.next().is_none().then_some(())
}

pub(super) async fn collect<'a, F>(
    config: &[u8],
    timeouts: Timeouts,
    serial: bool,
    read: F,
) -> Vec<RawSection>
where
    F: Fn(String) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> + Copy,
{
    let Ok(config) = serde_json::from_slice::<Value>(config) else {
        return vec![];
    };
    let Some(interfaces) = config
        .pointer("/interfaces/wireguard")
        .and_then(Value::as_object)
    else {
        return vec![];
    };
    let mut snapshot = WireguardSnapshot::default();
    for (name, iface) in interfaces {
        if iface.get("disable").is_none() {
            snapshot.interfaces.entry(name.clone()).or_default().vrf =
                iface["vrf"].as_str().unwrap_or("default").to_owned();
        }
    }
    if snapshot.interfaces.is_empty() {
        return vec![];
    }
    let mut stats = json!({});
    let specs = FIELDS.map(|field| section(WIREGUARD, &format!("{PATH} wg show all {field}")));
    let mut commands = Vec::new();
    for (field, raw) in FIELDS
        .into_iter()
        .zip(fetch_sections(specs.into(), timeouts, serial, read).await)
    {
        commands.push(raw.spec.command);
        let mut parsed = snapshot.clone();
        let ok = raw.result.ok().and_then(|b| {
            std::str::from_utf8(&b)
                .ok()?
                .lines()
                .enumerate()
                .try_for_each(|(i, line)| column(&mut parsed, &mut stats, field, i + 1, line))
        });
        if ok.is_some() {
            snapshot = parsed;
        } else {
            snapshot.unavailable.push(field.into());
        }
    }
    for peer in snapshot
        .interfaces
        .values_mut()
        .flat_map(|iface| iface.peers.values_mut())
    {
        if matches!(peer.endpoint_rows.as_slice(), [(_, Some(_))]) {
            peer.endpoint = peer.endpoint_rows.pop().and_then(|(_, ep)| ep);
        }
        if peer.allowed_rows.len() == 1 {
            peer.allowed_ips = peer.allowed_rows.pop().map(|(_, list)| list);
        }
    }
    let mut targets = BTreeMap::new();
    for iface in snapshot.interfaces.values() {
        let Some(listen) = iface.listen_port else {
            continue;
        };
        if iface.vrf != "default" {
            continue;
        }
        for ep in iface.peers.values().filter_map(|p| p.endpoint) {
            targets.insert((listen, ep), Vec::new());
        }
    }
    for ((listen, ep), answers) in &mut targets {
        let family = if ep.is_ipv4() { "ipv4" } else { "ipv6" };
        let filters = [
            format!("-d {} --sport {listen} --dport {}", ep.ip(), ep.port()),
            format!("-s {} --sport {} --dport {listen}", ep.ip(), ep.port()),
        ];
        let specs = filters.map(|f| {
            section(
                WIREGUARD,
                &format!("{PATH} conntrack -L -f {family} -p udp {f}"),
            )
        });
        for raw in fetch_sections(specs.into(), timeouts, serial, read).await {
            commands.push(raw.spec.command);
            answers.push(raw.result.ok().and_then(|b| parse_sessions(&b)));
        }
    }
    for iface in snapshot.interfaces.values_mut() {
        if iface.vrf != "default" {
            continue;
        }
        for peer in iface.peers.values_mut() {
            let Some(key) = iface.listen_port.zip(peer.endpoint) else {
                continue;
            };
            let Some(answers) = targets.get(&key) else {
                continue;
            };
            peer.coverage = match answers.iter().flatten().count() {
                2 => Coverage::Complete,
                1 => Coverage::Partial,
                _ => Coverage::Unavailable,
            };
            peer.sessions = answers
                .iter()
                .flatten()
                .flatten()
                .copied()
                .filter(|row| {
                    let [src, dst] = row.original;
                    (src.port() == key.0 && dst == key.1) || (src == key.1 && dst.port() == key.0)
                })
                .collect();
            peer.sessions.sort();
            peer.sessions.dedup();
        }
    }
    let encode = |result: serde_json::Result<Vec<u8>>| {
        result.map_err(|_| TransportError::Command("WireGuard observation encoding failed".into()))
    };
    vec![
        RawSection {
            spec: section(WIREGUARD, &commands.join("\n")),
            result: encode(serde_json::to_vec(&snapshot)),
        },
        RawSection {
            spec: SectionSpec {
                volatile: &["/*/*/handshake", "/*/*/bytes"],
                ..section(WIREGUARD_STATS, &commands[4..6].join("\n"))
            },
            result: encode(serde_json::to_vec(&stats)),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn only_public_fields_and_scoped_tuples_are_stored() {
        let config=br#"{"interfaces":{"wireguard":{"wg0":{"private-key":"synthetic-private","peer":{"hub":{"preshared-key":"synthetic-shared"}}}}}}"#;
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let rows=collect(config,std::time::Duration::from_secs(1).into(),true,|cmd| Box::pin(async move {
            assert!(!cmd.contains("dump") && !cmd.contains("private") && !cmd.contains("preshared"));
            let value=match cmd.split_whitespace().last().unwrap() {
                "listen-port"=>return Ok(b"wg0\t51821\n".to_vec()),
                "endpoints"=>"198.51.100.1:51820",
                "transfer"=>"100\t200",
                "latest-handshakes"=>"123",
                "allowed-ips"=>"0.0.0.0/0",
                "persistent-keepalive"=>"off",
                "51820"=>return Ok(b"udp 17 130 src=203.0.113.10 dst=198.51.100.1 sport=51821 dport=51820 src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=42000 [ASSURED] mark=0 use=1\n".to_vec()),
                "51821"=>return Err(TransportError::Command("permission denied".into())),
                _=>panic!("unexpected command")
            };
            Ok(format!("wg0\t{key}\t{value}\n").into_bytes())
        })).await;
        assert_eq!(rows.len(), 2);
        for row in &rows {
            let bytes = row.result.as_ref().unwrap();
            assert!(!String::from_utf8_lossy(bytes).contains("synthetic-"));
        }
        let snapshot: WireguardSnapshot =
            serde_json::from_slice(rows[0].result.as_ref().unwrap()).unwrap();
        let peer = &snapshot.interfaces["wg0"].peers[key];
        assert_eq!(peer.coverage, Coverage::Partial);
        assert_eq!(peer.sessions.len(), 1);
        assert_eq!(peer.sessions[0].reply[1].port(), 42000);
        assert!(peer.sessions[0].seen_reply);
    }
}

#[cfg(test)]
mod forwarding {
    use super::*;
    use rsim_core::{FieldValue, Header, PROTO_TCP, ReasonCode, Verdict};
    use rsim_engine::{Answer, Executor, Query, Twin};
    use rsim_ingest::{
        bgp,
        collected::{AddressRow, Collected, RouteRow, row_span},
        estate,
    };

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const WIDE: &str = "0.0.0.0/0";
    const NARROW: &str = "198.51.100.0/26";

    async fn observed(lists: &[&str], session: &str, fixed: bool) -> (Twin, WireguardSnapshot) {
        let mut cfg: Value = serde_json::from_slice(include_bytes!(
            "../../../rsim-ingest/tests/fixtures/vyos/r1-config.json"
        ))
        .unwrap();
        let peers = &mut cfg["interfaces"]["wireguard"]["wg0"]["peer"];
        peers["vpn"]["public-key"] = json!(KEY);
        if fixed {
            peers.as_object_mut().unwrap().remove("roam");
            for (id, proto, port) in [("10", "tcp", "40000"), ("100", "udp", "51821")] {
                let rule = &mut cfg["nat"]["source"]["rule"][id];
                rule["protocol"] = json!(proto);
                rule["translation"]["port"] = json!(port);
            }
        }
        if !session.is_empty() {
            cfg["firewall"]["ipv4"]["output"]["filter"]["default-action"] = json!("drop");
        }
        let config = serde_json::to_vec(&cfg).unwrap();
        let sections = collect(
            &config,
            std::time::Duration::from_secs(1).into(),
            true,
            |cmd| {
                Box::pin(async move {
                    let text = match cmd.split_whitespace().last().unwrap() {
                        "listen-port" => "wg0 51821\n".into(),
                        "endpoints" => format!("wg0 {KEY} 198.51.100.1:51820\n"),
                        "allowed-ips" => lists
                            .iter()
                            .map(|list| format!("wg0 {KEY} {list}\n"))
                            .collect(),
                        "persistent-keepalive" => format!("wg0 {KEY} off\n"),
                        "51820" => session.to_string(),
                        "51821" | "transfer" | "latest-handshakes" => String::new(),
                        _ => panic!("{cmd}"),
                    };
                    Ok(text.into_bytes())
                })
            },
        )
        .await;
        let bytes = sections[0].result.as_ref().unwrap();
        let snapshot: WireguardSnapshot = serde_json::from_slice(bytes).unwrap();
        let observed = bgp::Collected::Fresh(bytes.clone(), "r1/wireguard".into());
        let runtime =
            BTreeMap::from([("r1".into(), BTreeMap::from([(WIREGUARD.into(), observed)]))]);
        let collected = Collected {
            addresses: vec![AddressRow {
                interface: "pppoe0".into(),
                prefix: "203.0.113.10/32".into(),
                span: row_span("r1", "addresses", "b2", 0),
            }],
            routes: [
                ("0.0.0.0/0", "kernel", "pppoe0"),
                ("192.0.2.0/26", "connected", "eth0.10"),
                ("192.0.2.64/26", "connected", "eth0.110"),
                ("192.0.2.192/27", "connected", "eth0"),
                ("203.0.113.128/25", "connected", "eth1"),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (prefix, protocol, iface))| RouteRow {
                vrf: "default".into(),
                prefix: prefix.into(),
                protocol: protocol.into(),
                selected: true,
                next_hop: None,
                interface: Some(iface.into()),
                kind: None,
                active: None,
                span: row_span("r1", "routes", "b1", i as u64),
                distance: None,
                metric: None,
            })
            .collect(),
            ..Default::default()
        };
        let input = estate::Input::Vyos {
            name: "r1".into(),
            config,
            file: "r1/config".into(),
            collected,
        };
        let twin = estate::assemble_with(vec![input], &runtime)
            .builder
            .build()
            .unwrap();
        (twin, snapshot)
    }

    fn send(t: &Twin, src: &str) -> Answer {
        let h = Header::request(
            src.parse().unwrap(),
            "203.0.113.99".parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
        Executor::new(t)
            .run(&Query::path(t, &h).with_ingress("r1", "eth0.10"))
            .unwrap()
    }

    #[tokio::test]
    async fn conflicting_allowed_lists_are_scoped_to_the_peer() {
        for fixed in [true, false] {
            for rows in [
                vec![WIDE],
                vec![WIDE, WIDE],
                vec![NARROW],
                vec![NARROW, NARROW],
                vec![WIDE, NARROW],
                vec![NARROW, WIDE],
            ] {
                let (t, snap) = observed(&rows, "", fixed).await;
                let direct = send(&t, "192.0.2.42");
                assert!(matches!(direct.verdict(), Some(Verdict::Exit(_))));
                let a = send(&t, "192.0.2.10");
                assert!(a.replies.is_empty());
                if rows.first() != rows.last() {
                    assert!(
                        matches!(a.verdict(), Some(Verdict::Unknown(_))),
                        "{rows:?} {:?} {snap:?}",
                        a.verdict()
                    );
                    let b = a.branches().next().unwrap();
                    let end = b.steps.last().unwrap();
                    assert_eq!(
                        end.provenance
                            .iter()
                            .filter(|s| s.file.starts_with("r1/wireguard"))
                            .count(),
                        2
                    );
                } else if rows[0] == WIDE {
                    assert!(
                        matches!(a.verdict(), Some(Verdict::Exit(_))),
                        "{:?}",
                        a.verdict()
                    );
                } else {
                    assert!(
                        matches!(a.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::NoRoute)
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn udp_status_without_counters() {
        for marker in ["", "[UNREPLIED]"] {
            let line = format!(
                "udp 17 28 src=203.0.113.10 dst=198.51.100.1 sport=51821 dport=51820 {marker} src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=42000 mark=0 use=1\n"
            );
            let (t, snap) = observed(&[WIDE], &line, false).await;
            assert_eq!(
                snap.interfaces["wg0"].peers[KEY].sessions[0].seen_reply,
                marker.is_empty()
            );
            let a = send(&t, "192.0.2.10");
            let b = a.branches().next().unwrap();
            if marker.is_empty() {
                assert!(matches!(b.verdict, Verdict::Exit(_)));
                assert_eq!(
                    b.packets.witness().unwrap().current.src_port,
                    FieldValue::Known(42000)
                );
            } else {
                assert!(matches!(b.verdict, Verdict::Drop(_)));
            }
        }
    }

    #[test]
    fn conflicting_wireguard_endpoints() {
        for ends in [[1, 3], [3, 1], [1, 1]] {
            let mut snapshot = WireguardSnapshot::default();
            snapshot.interfaces.entry("wg0".into()).or_default();
            let mut stats = json!({});
            for (i, end) in ends.iter().enumerate() {
                column(
                    &mut snapshot,
                    &mut stats,
                    "endpoints",
                    i + 1,
                    &format!("wg0 {KEY} 198.51.100.{end}:51820"),
                )
                .unwrap();
            }
            assert_eq!(
                snapshot.interfaces["wg0"].peers[KEY].endpoint_rows.len(),
                if ends[0] == ends[1] { 1 } else { 2 }
            );
        }
    }

    #[tokio::test]
    async fn reverse_udp_packets_establish_the_observed_transport() {
        for (age, sent, received) in [(28, 180, 120), (29, 148, 92)] {
            for (port, marker, replies) in [
                (51821, "[ASSURED]", 1),
                (51821, "[UNREPLIED]", 0),
                (51821, "", 0),
                (51822, "", 1),
                (51821, "", 1),
            ] {
                let row = format!(
                    "udp 17 {age} src=203.0.113.10 dst=198.51.100.1 sport={port} dport=51820 packets=1 bytes={sent} src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=42000 packets={replies} bytes={} {marker} mark=0 use=1\n",
                    received * replies
                );
                let (t, snap) = observed(&[WIDE], &row, false).await;
                assert!(matches!(
                    send(&t, "192.0.2.42").verdict(),
                    Some(Verdict::Exit(_))
                ));
                let peer = &snap.interfaces["wg0"].peers[KEY];
                assert_eq!(peer.coverage, Coverage::Complete);
                let a = send(&t, "192.0.2.10");
                let b = a.branches().next().unwrap();
                assert!(a.replies.is_empty());
                if port == 51821 && replies > 0 {
                    assert!(
                        matches!(b.verdict,Verdict::Exit(e) if e.interface.as_str()=="pppoe0"),
                        "{peer:?} {:?}",
                        b.verdict
                    );
                    assert!(peer.sessions[0].seen_reply);
                    assert!(
                        b.steps
                            .iter()
                            .any(|s| s.function.as_str() == "r1/session-out"
                                && s.reason.code == ReasonCode::SessionMatched)
                    );
                    let h = b.packets.witness().unwrap().current;
                    assert_eq!(h.src_port, FieldValue::Known(42000));
                    assert_eq!(h.inner.unwrap().src_port, FieldValue::Unknown);
                } else {
                    assert!(matches!(b.verdict, Verdict::Drop(_)));
                    assert_eq!(b.steps.last().unwrap().function.as_str(), "r1/filter-out");
                }
            }
        }
    }

    #[tokio::test]
    async fn an_absent_endpoint_keeps_its_observation_row() {
        let config = br#"{"interfaces":{"wireguard":{"wg0":{}}}}"#;
        let rows = collect(
            config,
            std::time::Duration::from_secs(1).into(),
            true,
            |cmd| {
                Box::pin(async move {
                    if cmd.ends_with(" endpoints") {
                        Ok(format!("wg0 {KEY} (none)\n").into_bytes())
                    } else {
                        Ok(Vec::new())
                    }
                })
            },
        )
        .await;
        let snapshot: WireguardSnapshot =
            serde_json::from_slice(rows[0].result.as_ref().unwrap()).unwrap();
        let peer = &snapshot.interfaces["wg0"].peers[KEY];
        assert_eq!(peer.endpoint, None);
        assert_eq!(peer.endpoint_rows, vec![(1, None)]);
    }
}
