//! Applies fresh operational rows to the router copy used for lowering.

use crate::bgp::Answer;
use rsim_store::transport::{Coverage, WireguardSnapshot};

pub(crate) fn apply(cfg: &mut super::Config, answer: Answer<'_>) -> Vec<String> {
    let Answer::Fresh(bytes, file) = answer else {
        return vec!["WireGuard observations unavailable".into()];
    };
    let Ok(data) = serde_json::from_slice::<WireguardSnapshot>(bytes) else {
        return vec!["WireGuard observation schema not supported".into()];
    };
    let mut notes = Vec::new();
    for field in data.unavailable {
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
        }
        for peer in &mut iface.peers {
            let Some(info) = peer.public_key.as_ref().and_then(|k| row.peers.get(k)) else {
                continue;
            };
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
            }
            if info.allowed_ips.is_some() || !info.allowed_rows.is_empty() {
                peer.unread_allowed.clear();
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
            if info.coverage != Coverage::Unavailable
                && row.listen_port.is_some()
                && info.endpoint.is_some()
            {
                peer.sessions.clone_from(&info.sessions);
            }
        }
    }
    notes
}
