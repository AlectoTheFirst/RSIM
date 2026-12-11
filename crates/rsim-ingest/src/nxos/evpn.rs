//! The EVPN MAC/IP advertisement routes of an NX-OS switch (RFC 7432
//! section 9.1, RFC 9135): one route for each collected ARP or ND row of
//! the SVI of a VLAN with a layer 2 VNI and an EVPN instance, whose MAC has
//! a collected MAC table row of that VLAN on a local port.
//!
//! - `rd auto` of an EVPN instance is the router ID of the default VRF and
//!   32767 plus the VLAN. `route-target auto` is the AS and the VNI, for a
//!   2-byte AS.
//! - With symmetric IRB, the SVI is in a VRF with a layer 3 VNI. The route
//!   then has the EVPN export route targets of the VRF and the router MAC
//!   of the layer 3 VNI. Else the route has only the export route targets
//!   of the EVPN instance.
//! - The next hop is the address of the tunnel end.
//! - An EVPN instance whose route distinguisher or route targets are not
//!   known, and a VRF of a layer 3 VNI with no BGP process or no known
//!   router MAC, give no route.

use std::collections::BTreeSet;

use rsim_core::Prefix;
use rsim_routing::bgp::{AdminValue, BgpProcess, MacIp, RouteDistinguisher, RouteKey};

use super::config::{Config, Evi, Lines, VpcPort};
use super::lower::L;
use super::names::Names;
use super::vxlan::{Tunnel, is_tunnel};
use crate::bgp_peers::DEFAULT_VRF;
use crate::collected::Collected;

/// The offset of the VLAN in the value of `rd auto` of an EVPN instance.
const RD_AUTO_BASE: u32 = 32767;

/// The route distinguisher and the export route targets of the EVPN
/// instance `evi` of the VNI `vni` on the VLAN `vlan`, or `None` when one
/// of them is not known.
fn instance(
    evi: &Evi,
    vni: u32,
    vlan: u16,
    default: &BgpProcess,
) -> Option<(RouteDistinguisher, BTreeSet<AdminValue>)> {
    let rd = match evi.rd.as_deref()? {
        "auto" => AdminValue::Ipv4 {
            addr: default.router_id?,
            value: u16::try_from(RD_AUTO_BASE + u32::from(vlan)).ok()?,
        },
        v => v.parse().ok()?,
    };
    let export = evi
        .export
        .iter()
        .map(|v| match v.as_str() {
            "auto" => u16::try_from(default.asn.0)
                .ok()
                .map(|asn| AdminValue::As2 { asn, value: vni }),
            v => v.parse().ok(),
        })
        .collect::<Option<BTreeSet<AdminValue>>>()?;
    Some((RouteDistinguisher(rd), export))
}

/// The EVPN MAC/IP advertisement routes of the hosts of the switch with
/// the tunnel end `t`.
pub(super) fn hosts(
    l: &L<'_>,
    cfg: &Config,
    col: &Collected,
    names: &Names,
    t: &Tunnel,
) -> Vec<MacIp> {
    let procs = &cfg.bgp_routing.processes;
    let Some(default) = procs.iter().find(|p| p.vrf == DEFAULT_VRF) else {
        return Vec::new();
    };
    let local = |port: &str| {
        let name = names.resolve(port);
        !is_tunnel(&t.nve, port)
            && !is_tunnel(&t.nve, &name)
            && cfg
                .interfaces
                .iter()
                .any(|i| i.name == name && i.vpc != Some(VpcPort::PeerLink))
    };
    let mut out = Vec::new();
    for (vlan, l2) in &t.l2 {
        let Some(evi) = cfg.evis.get(&l2.vni) else {
            continue;
        };
        let Some((rd, mut targets)) = instance(evi, l2.vni, *vlan, default) else {
            continue;
        };
        let svi_name = format!("Vlan{vlan}");
        let Some(svi) = cfg
            .interfaces
            .iter()
            .find(|i| i.name.eq_ignore_ascii_case(&svi_name))
        else {
            continue;
        };
        let vrf = svi.vrf.as_deref().unwrap_or(DEFAULT_VRF);
        let router_mac = match t.l3.get(vrf) {
            Some(l3) => {
                let Ok(rmac) = &l3.rmac else {
                    continue;
                };
                let Some(p) = procs.iter().find(|p| p.vrf == vrf) else {
                    continue;
                };
                targets.extend(p.targets.evpn_export.iter().copied());
                Some(rmac.0)
            }
            None => None,
        };
        let mut spans = l2.spans.clone();
        spans.extend(evi.lines.iter().map(|x: &Lines| l.span(*x)));
        let mut seen = BTreeSet::new();
        for row in &col.neighbours {
            if names.resolve(&row.interface) != svi.name {
                continue;
            }
            let (Some(ip), Some(mac)) = (row.ip.value(), row.mac.as_ref().and_then(|m| m.value()))
            else {
                continue;
            };
            let Some(m) = col.macs.iter().find(|m| {
                m.vlan == u64::from(*vlan)
                    && m.mac.value() == Some(mac)
                    && m.port.as_deref().is_some_and(local)
            }) else {
                continue;
            };
            let prefix = Prefix::host(ip);
            if !seen.insert(prefix) {
                continue;
            }
            let mut s = spans.clone();
            s.push(row.span.clone());
            s.push(m.span.clone());
            out.push(MacIp {
                key: RouteKey::evpn_mac_ip(rd, prefix),
                mac: mac.0,
                vni: l2.vni,
                next_hop: Some(t.source),
                route_targets: targets.clone(),
                router_mac,
                spans: s,
            });
        }
    }
    out
}
