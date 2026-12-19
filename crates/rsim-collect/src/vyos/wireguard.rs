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
            if line.contains("[UNREPLIED]") {
                row.seen_reply = false;
            }
            Some(row)
        })
        .collect()
}

fn column(
    snapshot: &mut WireguardSnapshot,
    stats: &mut Value,
    field: &str,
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
        "endpoints" if value != "(none)" => peer.endpoint = Some(value.parse().ok()?),
        "endpoints" => {}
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
            peer.allowed_ips = Some(ips);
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
                .try_for_each(|line| column(&mut parsed, &mut stats, field, line))
        });
        if ok.is_some() {
            snapshot = parsed;
        } else {
            snapshot.unavailable.push(field.into());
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
