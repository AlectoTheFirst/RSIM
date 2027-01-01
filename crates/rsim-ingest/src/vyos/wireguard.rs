//! Applies fresh operational rows to the router copy used for lowering.

use crate::bgp::{Answer, Collected};
use rsim_core::SourceSpan;
use rsim_store::transport::{Coverage, UdpObservation, WireguardSnapshot};
use serde_json::Value;

pub(crate) fn apply(
    cfg: &mut super::Config,
    observation: &Collected,
    stats: Option<&Collected>,
) -> Vec<String> {
    let answer = observation.answer();
    let Answer::Fresh(bytes, file) = answer else {
        return vec!["WireGuard observations unavailable".into()];
    };
    let Ok(data) = serde_json::from_slice::<WireguardSnapshot>(bytes) else {
        return vec!["WireGuard observation schema not supported".into()];
    };
    let mut notes = Vec::new();
    let age = match observation {
        Collected::Timed {
            observed_ms,
            selected_ms,
            ..
        } => selected_ms.saturating_sub(*observed_ms),
        _ => 0,
    };
    let same_capture = match (observation, stats) {
        (
            Collected::Timed {
                observed_ms,
                selected_ms,
                ..
            },
            Some(Collected::Timed {
                observed_ms: at,
                selected_ms: selected,
                ..
            }),
        ) => at == observed_ms && selected == selected_ms && at <= selected,
        (Collected::Fresh(..), Some(Collected::Fresh(..))) => true,
        _ => false,
    };
    let (stats_data, stats_file) = match stats.filter(|_| same_capture).map(Collected::answer) {
        Some(Answer::Fresh(bytes, name)) => (serde_json::from_slice::<Value>(bytes).ok(), name),
        _ => (None, file),
    };
    let current = stats_data
        .as_ref()
        .filter(|v| v["wireguard_evidence_v1"] == true);
    for field in &data.unavailable {
        notes.push(format!("WireGuard {field} unavailable"));
    }
    for iface in &mut cfg.interfaces {
        let Some(row) = data.interfaces.get(&iface.name) else {
            continue;
        };
        if iface.kind != super::config::Kind::Wireguard
            || row.vrf != iface.vrf.as_deref().unwrap_or("default")
        {
            continue;
        }
        if let Some(port) = row.listen_port.filter(|p| *p != 0) {
            if iface.port.as_ref().is_some_and(|p| p != &port.to_string()) {
                notes.push(format!(
                    "{} observed listen port {port} differs from configuration",
                    iface.name
                ));
            }
            iface.port = Some(port.to_string());
        } else if current.is_some() {
            iface.port = None;
            notes.push(format!("{} current listen port unavailable", iface.name));
        }
        let complete = current.is_some_and(|metrics| {
            row.listen_port.is_some()
                && data.unavailable.is_empty()
                && row.peers.iter().all(|(key, p)| {
                    let stat = &metrics[&iface.name][key];
                    (p.endpoint.is_some() || !p.endpoint_rows.is_empty())
                        && (p.allowed_ips.is_some() || !p.allowed_rows.is_empty())
                        && p.keepalive_seconds.is_some()
                        && stat["handshake"].is_u64()
                        && stat["bytes"].is_array()
                })
        });
        if complete {
            // The input configuration remains immutable. Only the operational
            // copy used to build this generation drops inactive peers.
            iface.peers.retain(|p| {
                p.public_key
                    .as_ref()
                    .is_some_and(|k| row.peers.contains_key(k))
            });
        }
        let configured = iface
            .peers
            .iter()
            .filter_map(|p| p.public_key.clone())
            .collect::<std::collections::BTreeSet<_>>();
        for key in row.peers.keys().filter(|k| !configured.contains(*k)) {
            let digest = blake3::hash(key.as_bytes()).to_hex();
            let name = format!("observed-{}", &digest[..16]);
            iface.peers.push(super::config::WireguardPeer {
                public_key: Some(key.clone()),
                observation: None,
                sessions: Vec::new(),
                transport_gap: false,
                transport_spans: Vec::new(),
                name,
                allowed_ips: Vec::new(),
                unread_allowed: Vec::new(),
                allowed_rows: Vec::new(),
                endpoint_conflicts: Vec::new(),
                address: None,
                port: None,
                lines: iface.lines,
            });
        }
        for peer in &mut iface.peers {
            let Some((key, info)) = peer
                .public_key
                .as_ref()
                .and_then(|k| row.peers.get_key_value(k))
            else {
                if current.is_some() {
                    peer.address = None;
                    peer.port = None;
                    peer.observation = Some(SourceSpan::line(file, 1));
                }
                continue;
            };
            let live_only = !configured.contains(key);
            let name = format!("{} peer {}", iface.name, peer.name);
            peer.observation = Some(rsim_core::SourceSpan::line(file, 1));
            if let [(row, None)] = info.endpoint_rows.as_slice() {
                peer.address = None;
                peer.port = None;
                peer.observation = Some(rsim_core::SourceSpan::row(file, *row));
            } else if !info.endpoint_rows.is_empty() {
                notes.push(format!("{name} conflicting observed endpoints"));
                peer.address = None;
                peer.port = None;
                peer.observation = None;
                peer.endpoint_conflicts = info
                    .endpoint_rows
                    .iter()
                    .map(|(row, _)| rsim_core::SourceSpan::row(file, *row))
                    .collect();
            } else if let Some(endpoint) = info.endpoint.filter(|ep| ep.port() != 0) {
                let ip = endpoint.ip().to_string();
                let port = endpoint.port().to_string();
                if peer.address.as_ref().is_some_and(|a| a != &ip)
                    || peer.port.as_ref().is_some_and(|p| p != &port)
                {
                    notes.push(format!(
                        "{name} observed endpoint {endpoint} differs from configuration"
                    ));
                }
                peer.address = Some(ip);
                peer.port = Some(port);
            } else if current.is_some() {
                peer.address = None;
                peer.port = None;
            }
            if info.allowed_ips.is_some() || !info.allowed_rows.is_empty() {
                peer.unread_allowed.clear();
            } else if live_only || current.is_some() {
                peer.allowed_ips.clear();
                peer.unread_allowed.push(peer.lines);
            }
            peer.allowed_rows = info
                .allowed_rows
                .iter()
                .map(|(row, list)| (rsim_core::SourceSpan::row(file, *row), list.clone()))
                .collect();
            if !peer.allowed_rows.is_empty() {
                notes.push(format!("{name} conflicting observed allowed IPs"));
                peer.observation = None;
                peer.allowed_ips.clear();
            } else if let Some(allowed) = &info.allowed_ips {
                let mut configured = peer.allowed_ips.clone();
                configured.sort();
                if configured != *allowed {
                    notes.push(format!(
                        "{name} observed allowed IPs differ from configuration"
                    ));
                    peer.allowed_ips = allowed.clone();
                }
            }
            if info.coverage != Coverage::Complete {
                notes.push(format!("{name} transport evidence {:?}", info.coverage));
            }
            if row.vrf != "default" || iface.port.is_none() || info.endpoint.is_none() {
                peer.transport_gap = current.is_some();
                continue;
            }
            if let Some(metrics) = current {
                let stat = &metrics[&iface.name][key];
                let rows =
                    serde_json::from_value::<Vec<UdpObservation>>(stat["conntrack_v1"].clone());
                let Ok(observations) = rows else {
                    peer.transport_gap = true;
                    notes.push(format!("{name} UDP status unavailable"));
                    continue;
                };
                let mut tuples: Vec<_> = observations.iter().map(|r| r.session).collect();
                tuples.sort();
                tuples.dedup();
                if tuples != info.sessions {
                    peer.transport_gap = true;
                    notes.push(format!("{name} UDP tuples differ between observations"));
                    continue;
                }
                peer.transport_gap = info.coverage != Coverage::Complete;
                for o in observations {
                    peer.transport_spans
                        .push(SourceSpan::row(stats_file, o.row));
                    peer.sessions.push(rsim_functions::ObservedTransport {
                        original: o.session.original,
                        reply: o.session.reply,
                        seen_reply: Some(o.session.seen_reply),
                        remaining_ms: Some(
                            (u64::from(o.remaining_seconds) * 1000).saturating_sub(age),
                        ),
                    });
                }
            } else if stats.is_some() && stats_data.is_none() {
                peer.transport_gap = true;
                notes.push(format!("{name} UDP status has no matching capture"));
            } else if info.coverage != Coverage::Unavailable {
                // Older markerless records may have had their status inferred
                // from zero counters. They still identify the tuple direction.
                peer.sessions = info
                    .sessions
                    .iter()
                    .map(|r| rsim_functions::ObservedTransport {
                        original: r.original,
                        reply: r.reply,
                        seen_reply: r.seen_reply.then_some(true),
                        remaining_ms: None,
                    })
                    .collect();
            }
        }
    }
    notes
}
