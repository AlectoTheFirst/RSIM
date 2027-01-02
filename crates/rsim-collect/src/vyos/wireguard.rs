//! Read only individual public WireGuard fields. The dump format contains secrets.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use rsim_store::transport::{
    Coverage, UdpObservation, UdpSession, WIREGUARD, WIREGUARD_STATS, WireguardSnapshot,
};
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

type Fields<'a> = std::iter::Peekable<std::str::SplitWhitespace<'a>>;

fn tuple(words: &mut Fields<'_>) -> Option<[SocketAddr; 2]> {
    let src: IpAddr = words.next()?.strip_prefix("src=")?.parse().ok()?;
    let dst: IpAddr = words.next()?.strip_prefix("dst=")?.parse().ok()?;
    let sport = words.next()?.strip_prefix("sport=")?.parse().ok()?;
    let dport = words.next()?.strip_prefix("dport=")?.parse().ok()?;
    Some([SocketAddr::new(src, sport), SocketAddr::new(dst, dport)])
}

fn accounting(words: &mut Fields<'_>) -> Option<Option<[u64; 2]>> {
    if !words.peek().is_some_and(|s| s.starts_with("packets=")) {
        return Some(None);
    }
    let count = words.next()?.strip_prefix("packets=")?.parse().ok()?;
    let bytes = words.next()?.strip_prefix("bytes=")?.parse().ok()?;
    Some(Some([count, bytes]))
}

/// The default conntrack -L formatter emits UNREPLIED before the second
/// tuple when IPS_SEEN_REPLY is clear. Accounting resets independently.
fn parse_sessions(
    bytes: &[u8],
    listen: u16,
    endpoint: SocketAddr,
    inbound: bool,
) -> Option<Vec<UdpObservation>> {
    std::str::from_utf8(bytes)
        .ok()?
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, line)| {
            let mut fields = line.split_whitespace().peekable();
            if fields.next()? != "udp" || fields.next()? != "17" {
                return None;
            }
            let remaining_seconds = fields.next()?.parse().ok()?;
            let original = tuple(&mut fields)?;
            let sent = accounting(&mut fields)?;
            let seen_reply = fields.next_if_eq(&"[UNREPLIED]").is_none();
            let reply = tuple(&mut fields)?;
            let received = accounting(&mut fields)?;
            let assured = fields.next_if_eq(&"[ASSURED]").is_some();
            if (!seen_reply && assured) || sent.is_some() != received.is_some() {
                return None;
            }
            // Only default-zone observations have a matching lookup context.
            for field in fields {
                let (name, value) = field.split_once('=')?;
                match name {
                    "zone" if value == "0" => {}
                    "mark" | "secmark" | "use" | "id" | "delta-time" => {
                        value.parse::<u64>().ok()?;
                    }
                    _ => return None,
                }
            }
            let [src, dst] = original;
            let matches = if inbound {
                src == endpoint && dst.port() == listen
            } else {
                src.port() == listen && dst == endpoint
            };
            if !matches
                || original
                    .iter()
                    .chain(&reply)
                    .any(|s| s.port() == 0 || s.is_ipv4() != endpoint.is_ipv4())
            {
                return None;
            }
            Some(UdpObservation {
                session: UdpSession {
                    original,
                    reply,
                    seen_reply,
                },
                remaining_seconds,
                assured,
                accounting: [sent, received],
                inbound,
                row: u32::try_from(i + 1).ok()?,
            })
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
        let mut field_stats = stats.clone();
        let ok = raw.result.ok().and_then(|b| {
            std::str::from_utf8(&b)
                .ok()?
                .lines()
                .enumerate()
                .try_for_each(|(i, line)| column(&mut parsed, &mut field_stats, field, i + 1, line))
        });
        if ok.is_some() {
            snapshot = parsed;
            stats = field_stats;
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
        for (i, raw) in fetch_sections(specs.into(), timeouts, serial, read)
            .await
            .into_iter()
            .enumerate()
        {
            commands.push(raw.spec.command);
            answers.push(
                raw.result
                    .ok()
                    .and_then(|b| parse_sessions(&b, *listen, *ep, i == 1)),
            );
        }
    }
    for (name, iface) in &mut snapshot.interfaces {
        if iface.vrf != "default" {
            continue;
        }
        for (public, peer) in &mut iface.peers {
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
            let observations: Vec<_> = answers.iter().flatten().flatten().copied().collect();
            peer.sessions = observations.iter().map(|row| row.session).collect();
            stats[name][public]["conntrack_v1"] = json!(observations);
            peer.sessions.sort();
            peer.sessions.dedup();
        }
    }
    stats["wireguard_evidence_v1"] = json!(true);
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
                ..section(WIREGUARD_STATS, &commands[4..].join("\n"))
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
            let value=match cmd.strip_prefix(PATH).unwrap().strip_prefix(' ').unwrap() {
                "wg show all listen-port"=>return Ok(b"wg0\t51821\n".to_vec()),
                "wg show all endpoints"=>"198.51.100.1:51820",
                "wg show all transfer"=>"100\t200",
                "wg show all latest-handshakes"=>"123",
                "wg show all allowed-ips"=>"0.0.0.0/0",
                "wg show all persistent-keepalive"=>"off",
                "conntrack -L -f ipv4 -p udp -d 198.51.100.1 --sport 51821 --dport 51820"=>return Ok(b"udp 17 130 src=203.0.113.10 dst=198.51.100.1 sport=51821 dport=51820 src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=42000 [ASSURED] mark=0 use=1\n".to_vec()),
                "conntrack -L -f ipv4 -p udp -s 198.51.100.1 --sport 51820 --dport 51821"=>return Err(TransportError::Command("permission denied".into())),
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

    #[test]
    fn udp_status_requires_the_requested_orientation_and_a_complete_record() {
        let ep = "198.51.100.1:51820".parse().unwrap();
        let orig = "udp 17 28 src=203.0.113.10 dst=198.51.100.1 sport=51821 dport=51820";
        let reply = "src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=42000";
        let valid = format!("{orig} packets=1 bytes=90 {reply} packets=0 bytes=0 mark=0 use=1");
        let decode = |row: &str| parse_sessions(row.as_bytes(), 51821, ep, false);
        let row = decode(&valid).unwrap()[0];
        assert!(row.session.seen_reply);
        assert!(!row.assured);
        assert_eq!(row.accounting, [Some([1, 90]), Some([0, 0])]);
        assert_eq!(row.remaining_seconds, 28);
        assert_eq!(row.session.reply[1].port(), 42000);
        assert!(parse_sessions(valid.as_bytes(), 51821, ep, true).is_none());
        assert!(decode("").unwrap().is_empty());
        for damaged in [
            orig.to_string(),
            format!("{orig} [UNREPLIED] {reply} [ASSURED]"),
            format!("{orig} {reply} [UNREPLIED]"),
            format!("{orig} {reply} zone=2"),
            format!("{orig} {reply} packets=0 bytes=0"),
            valid.replace("dport=51820", "dport=51821"),
            valid.replace("src=198.51.100.1", "src=2001:db8::1"),
            valid.replace("udp 17 28", "udp 17 unknown"),
        ] {
            assert!(decode(&damaged).is_none(), "{damaged}");
        }
    }

    #[test]
    fn both_ipv6_selectors_match_the_original_tuple_in_the_default_zone() {
        let local = "src=2001:db8:1::10 dst=2001:db8:2::1 sport=51821 dport=51820";
        let remote = "src=2001:db8:2::1 dst=2001:db8:1::10 sport=51820 dport=51821";
        let peer: SocketAddr = "[2001:db8:2::1]:51820".parse().unwrap();
        for (inbound, original, reply) in [(true, remote, local), (false, local, remote)] {
            let row = format!("udp 17 10 {original} [UNREPLIED] {reply} zone=0 use=1");
            let bytes = row.as_bytes();
            let result = parse_sessions(bytes, 51821, peer, inbound).unwrap();
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].inbound, inbound);
            assert_eq!(result[0].session.original[usize::from(!inbound)], peer);
            assert!(!result[0].session.seen_reply);
            assert!(parse_sessions(bytes, 51821, peer, !inbound).is_none());
            assert!(parse_sessions(bytes, 51822, peer, inbound).is_none());
            assert!(
                parse_sessions(
                    row.replace("zone=0", "zone=2").as_bytes(),
                    51821,
                    peer,
                    inbound
                )
                .is_none()
            );
        }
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

    const SECOND: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const OUT: &str = "conntrack -L -f ipv4 -p udp -d 198.51.100.1 --sport 51821 --dport 51820";
    const IN: &str = "conntrack -L -f ipv4 -p udp -s 198.51.100.1 --sport 51820 --dport 51821";
    const OTHER_OUT: &str =
        "conntrack -L -f ipv4 -p udp -d 198.51.100.2 --sport 51821 --dport 51820";
    const OTHER_IN: &str =
        "conntrack -L -f ipv4 -p udp -s 198.51.100.2 --sport 51820 --dport 51821";

    #[derive(Clone, Copy, Default)]
    struct Capture<'a> {
        outbound: &'a str,
        inbound: &'a str,
        live_only: Option<&'a str>,
        missing_endpoint: bool,
        age_ms: u64,
        deny_second_peer: bool,
        stale_stats: bool,
    }

    async fn observed(lists: &[&str], outbound: &str, fixed: bool) -> (Twin, WireguardSnapshot) {
        capture(
            lists,
            Capture {
                outbound,
                ..Default::default()
            },
            fixed,
        )
        .await
    }

    async fn capture(lists: &[&str], reads: Capture<'_>, fixed: bool) -> (Twin, WireguardSnapshot) {
        let mut cfg: Value = serde_json::from_slice(include_bytes!(
            "../../../rsim-ingest/tests/fixtures/vyos/r1-config.json"
        ))
        .unwrap();
        if reads.deny_second_peer {
            // The second peer uses .2 on the underlay. Give the local tunnel
            // an independent address in both the base and the changed capture.
            let wg = &mut cfg["interfaces"]["wireguard"]["wg0"];
            wg["address"] = json!("198.51.100.254/32");
            wg["peer"]["vpn"]["allowed-ips"] = json!("203.0.113.0/24");
        }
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
        if !reads.outbound.is_empty() || !reads.inbound.is_empty() {
            cfg["firewall"]["ipv4"]["output"]["filter"]["default-action"] = json!("drop");
        } else if reads.deny_second_peer {
            cfg["firewall"]["ipv4"]["output"]["filter"] = json!({
                "default-action":"accept","rule":{"15":{"action":"drop","protocol":"udp",
                "destination":{"address":"198.51.100.2","port":"51820"}}}
            });
        }
        let config = serde_json::to_vec(&cfg).unwrap();
        let sections = collect(
            &config,
            std::time::Duration::from_secs(1).into(),
            true,
            |cmd| {
                Box::pin(async move {
                    let command = cmd.strip_prefix(PATH).unwrap().strip_prefix(' ').unwrap();
                    let mut text = match command {
                        "wg show all listen-port" => "wg0 51821\n".into(),
                        "wg show all endpoints" => format!("wg0 {KEY} 198.51.100.1:51820\n"),
                        "wg show all allowed-ips" => lists
                            .iter()
                            .map(|list| format!("wg0 {KEY} {list}\n"))
                            .collect(),
                        "wg show all persistent-keepalive" => format!("wg0 {KEY} off\n"),
                        "wg show all transfer" => format!("wg0 {KEY} 100 200\n"),
                        "wg show all latest-handshakes" => format!("wg0 {KEY} 120\n"),
                        OUT => reads.outbound.to_owned(),
                        IN => reads.inbound.to_owned(),
                        OTHER_OUT | OTHER_IN if reads.live_only.is_some() => String::new(),
                        _ => panic!("unexpected command {cmd}"),
                    };
                    if let Some(prefix) = reads.live_only {
                        let value = match command {
                            "wg show all endpoints" if !reads.missing_endpoint => {
                                Some("198.51.100.2:51820")
                            }
                            "wg show all allowed-ips" => Some(prefix),
                            "wg show all persistent-keepalive" => Some("off"),
                            "wg show all transfer" => Some("0 0"),
                            "wg show all latest-handshakes" => Some("0"),
                            _ => None,
                        };
                        if let Some(v) = value {
                            text.push_str(&format!("wg0 {SECOND} {v}\n"));
                        }
                    }
                    Ok(text.into_bytes())
                })
            },
        )
        .await;
        let mut expected = vec![OUT, IN];
        if reads.live_only.is_some() && !reads.missing_endpoint {
            expected.extend([OTHER_OUT, OTHER_IN]);
        }
        let requested: Vec<_> = sections[0].spec.command.lines().skip(6).collect();
        assert_eq!(
            requested,
            expected
                .iter()
                .map(|cmd| format!("{PATH} {cmd}"))
                .collect::<Vec<_>>()
        );
        let bytes = sections[0].result.as_ref().unwrap();
        let snapshot: WireguardSnapshot = serde_json::from_slice(bytes).unwrap();
        let reading = |bytes, file: &str| bgp::Collected::Timed {
            bytes,
            file: file.into(),
            observed_ms: 1000,
            selected_ms: 1000 + reads.age_ms,
        };
        let observed = reading(bytes.clone(), "r1/wireguard");
        let stats = if reads.stale_stats {
            bgp::Collected::Failed("no current WireGuard observation in this cycle".into())
        } else {
            reading(
                sections[1].result.as_ref().unwrap().clone(),
                "r1/wireguard_stats",
            )
        };
        let runtime = BTreeMap::from([(
            "r1".into(),
            BTreeMap::from([
                (WIREGUARD.into(), observed),
                (WIREGUARD_STATS.into(), stats),
            ]),
        )]);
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
        send_to(t, src, "203.0.113.99")
    }

    fn send_to(t: &Twin, src: &str, dst: &str) -> Answer {
        let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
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
            assert_eq!(a.branch_count(), 1);
            assert!(a.replies.is_empty());
            if marker.is_empty() {
                assert!(matches!(b.verdict,Verdict::Exit(e) if e.interface.as_str()=="pppoe0"));
                assert_eq!(
                    b.packets.witness().unwrap().current.src_port,
                    FieldValue::Known(42000)
                );
            } else {
                assert!(matches!(b.verdict, Verdict::Drop(_)));
                assert_eq!(b.steps.last().unwrap().function.as_str(), "r1/filter-out");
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
            let endpoint = |n| {
                Some(
                    format!("198.51.100.{n}:51820")
                        .parse::<SocketAddr>()
                        .unwrap(),
                )
            };
            let mut rows = vec![(1, endpoint(ends[0]))];
            if ends[0] != ends[1] {
                rows.push((2, endpoint(ends[1])));
            }
            assert_eq!(snapshot.interfaces["wg0"].peers[KEY].endpoint_rows, rows);
            assert_eq!(
                snapshot.interfaces["wg0"].peers[KEY].endpoint_rows.len(),
                if ends[0] == ends[1] { 1 } else { 2 }
            );
        }
    }

    #[tokio::test]
    async fn reverse_udp_packets_establish_the_observed_transport() {
        for (age, sent, received) in [(28, 180, 120), (29, 148, 92)] {
            for (marker, replies) in [("[ASSURED]", 1), ("[UNREPLIED]", 0), ("", 0), ("", 1)] {
                let unreplied = if marker == "[UNREPLIED]" { marker } else { "" };
                let assured = if marker == "[ASSURED]" { marker } else { "" };
                let row = format!(
                    "udp 17 {age} src=203.0.113.10 dst=198.51.100.1 sport=51821 dport=51820 packets=1 bytes={sent} {unreplied} src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=42000 packets={replies} bytes={} {assured} mark=0 use=1\n",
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
                if marker != "[UNREPLIED]" {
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
    async fn corrupt_tuple_outside_the_requested_source_port_is_rejected() {
        let corrupt = "udp 17 28 src=203.0.113.10 dst=198.51.100.1 sport=51822 dport=51820 src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=42000 [ASSURED] mark=0 use=1\n";
        let (t, snap) = observed(&[WIDE], corrupt, false).await;
        let peer = &snap.interfaces["wg0"].peers[KEY];
        assert!(peer.sessions.is_empty());
        assert_eq!(peer.coverage, Coverage::Partial);
        let blocked = send(&t, "192.0.2.10");
        assert_eq!(blocked.branch_count(), 1);
        assert!(
            matches!(blocked.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::MatchUnknown&&r.detail.contains("UDP session lookup incomplete")),
            "{:?}",
            blocked.verdict()
        );
        assert!(matches!(
            send(&t, "192.0.2.42").verdict(),
            Some(Verdict::Exit(_))
        ));
        let fixed = corrupt.replace("sport=51822", "sport=51821");
        let (t, snap) = observed(&[WIDE], &fixed, false).await;
        let peer = &snap.interfaces["wg0"].peers[KEY];
        assert_eq!(peer.coverage, Coverage::Complete);
        assert_eq!(peer.sessions.len(), 1);
        let a = send(&t, "192.0.2.10");
        assert_eq!(a.branch_count(), 1);
        assert!(matches!(a.verdict(),Some(Verdict::Exit(e)) if e.interface.as_str()=="pppoe0"));
        assert_eq!(
            a.branches()
                .next()
                .unwrap()
                .packets
                .witness()
                .unwrap()
                .current
                .src_port,
            FieldValue::Known(42000)
        );
    }

    #[tokio::test]
    async fn the_first_reply_of_an_unreplied_inbound_transport_is_established() {
        for (ttl, age_ms) in [(28, 0), (0, 0), (28, 27_999), (28, 28_000), (28, 0)] {
            let line = format!(
                "udp 17 {ttl} src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=51821 [UNREPLIED] src=203.0.113.10 dst=198.51.100.1 sport=51821 dport=51820 mark=0 use=1\n"
            );
            let (t, snap) = capture(
                &[WIDE],
                Capture {
                    inbound: &line,
                    age_ms,
                    ..Default::default()
                },
                false,
            )
            .await;
            let peer = &snap.interfaces["wg0"].peers[KEY];
            assert_eq!(peer.coverage, Coverage::Complete);
            assert_eq!(peer.sessions.len(), 1);
            let session = peer.sessions[0];
            assert!(!session.seen_reply);
            assert_eq!(
                session.reply,
                [
                    "203.0.113.10:51821".parse().unwrap(),
                    "198.51.100.1:51820".parse().unwrap()
                ]
            );
            let a = send(&t, "192.0.2.10");
            let b = a.branches().next().unwrap();
            if ttl == 0 || age_ms == 28_000 {
                assert!(matches!(b.verdict, Verdict::Drop(_)));
                assert_eq!(b.steps.last().unwrap().function.as_str(), "r1/filter-out");
            } else {
                assert!(
                    matches!(b.verdict, Verdict::Exit(e) if e.interface.as_str()=="pppoe0"),
                    "{:?}",
                    b.verdict
                );
                let lookup = b
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "r1/session-out")
                    .unwrap();
                assert_eq!(lookup.reason.code, ReasonCode::SessionMatched);
                let current = b.packets.witness().unwrap().current;
                assert_eq!(current.src_port, FieldValue::Known(51821));
                assert_eq!(current.dst_port, FieldValue::Known(51820));
                let inner = current.inner.unwrap();
                assert_eq!(
                    inner.dst_ip,
                    FieldValue::Known("203.0.113.99".parse().unwrap())
                );
                assert_eq!(inner.dst_port, FieldValue::Known(443));
            }
            assert!(matches!(
                send(&t, "192.0.2.42").verdict(),
                Some(Verdict::Exit(_))
            ));
        }
    }

    #[tokio::test]
    async fn stale_or_conflicting_udp_status_cannot_certify_the_transport() {
        let first = "udp 17 28 src=203.0.113.10 dst=198.51.100.1 sport=51821 dport=51820";
        let second = "src=198.51.100.1 dst=203.0.113.10 sport=51820 dport=42000 mark=0 use=1";
        let good = format!("{first} {second}\n");
        let conflict = format!("{good}{first} [UNREPLIED] {second}\n");
        for (outbound, stale_stats) in [
            (&good, false),
            (&good, true),
            (&conflict, false),
            (&good, false),
        ] {
            let (t, _) = capture(
                &[WIDE],
                Capture {
                    outbound,
                    stale_stats,
                    ..Default::default()
                },
                false,
            )
            .await;
            let a = send(&t, "192.0.2.10");
            if stale_stats || outbound == &conflict {
                assert!(
                    matches!(a.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::MatchUnknown)
                );
            } else {
                assert!(
                    matches!(a.verdict(), Some(Verdict::Exit(e)) if e.interface.as_str() == "pppoe0")
                );
            }
            assert!(matches!(
                send(&t, "192.0.2.42").verdict(),
                Some(Verdict::Exit(_))
            ));
        }
    }

    #[tokio::test]
    async fn live_only_peer_owns_only_its_observed_prefix() {
        let lists = &["203.0.113.0/24"];
        let base = Capture {
            deny_second_peer: true,
            ..Default::default()
        };
        let (pinned, _) = capture(lists, base, true).await;
        for (prefix, missing, outcome) in [
            (Some("203.0.113.99/32"), false, rsim_core::VerdictKind::Drop),
            (
                Some("203.0.113.100/32"),
                false,
                rsim_core::VerdictKind::Exit,
            ),
            (
                Some("203.0.113.99/32"),
                true,
                rsim_core::VerdictKind::Unknown,
            ),
            (None, false, rsim_core::VerdictKind::Exit),
            (Some("203.0.113.99/32"), false, rsim_core::VerdictKind::Drop),
        ] {
            let (t, snapshot) = capture(
                lists,
                Capture {
                    live_only: prefix,
                    missing_endpoint: missing,
                    ..base
                },
                true,
            )
            .await;
            let mut peers = json!({
                (KEY): {
                    "endpoint":"198.51.100.1:51820", "allowed_ips":["203.0.113.0/24"],
                    "keepalive_seconds":0, "sessions":[], "coverage":"complete"
                }
            });
            if let Some(prefix) = prefix {
                peers[SECOND] = json!({
                    "endpoint":(!missing).then_some("198.51.100.2:51820"),
                    "allowed_ips":[prefix], "keepalive_seconds":0, "sessions":[],
                    "coverage":if missing { "unavailable" } else { "complete" }
                });
            }
            let expected = json!({
                "interfaces":{"wg0":{"vrf":"default","listen_port":51821,"peers":peers}},
                "unavailable":[]
            });
            assert_eq!(serde_json::to_value(&snapshot).unwrap(), expected);
            let a = send(&t, "192.0.2.10");
            assert_eq!(
                a.single_summary().unwrap().kind(),
                Some(outcome),
                "{:?}",
                a.verdict()
            );
            if outcome == rsim_core::VerdictKind::Drop {
                let b = a.branches().next().unwrap();
                let last = b.steps.last().unwrap();
                assert_eq!(last.function.as_str(), "r1/filter-out");
                assert!(last.reason.detail.contains("15"));
                assert_eq!(
                    b.packets.witness().unwrap().current.dst_ip,
                    FieldValue::Known("198.51.100.2".parse().unwrap())
                );
            }
            let control = send_to(&t, "192.0.2.10", "203.0.113.98");
            assert!(matches!(control.verdict(), Some(Verdict::Exit(_))));
            assert_eq!(
                control
                    .branches()
                    .next()
                    .unwrap()
                    .packets
                    .witness()
                    .unwrap()
                    .current
                    .dst_ip,
                FieldValue::Known("198.51.100.1".parse().unwrap())
            );
            assert!(matches!(
                send(&pinned, "192.0.2.10").verdict(),
                Some(Verdict::Exit(_))
            ));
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
