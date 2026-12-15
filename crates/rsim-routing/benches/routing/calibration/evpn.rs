//! Two sites, one independent iBGP EVPN link per leaf pair. A leaf
//! advertises each local binding to the other site. Only remote leaves
//! may import a host route. Vary route-target overlap independently of
//! the number of tenants and hosts. Withdraw the first binding.
//! RSIM_ROUTING_EVPN_REDUNDANT=1 instead connects each group of eight
//! leaves to two reflectors. RSIM_ROUTING_SPEAKERS counts all devices
//! in that mode and must be a multiple of ten.
//! With at least one host on every leaf, RSIM_ROUTING_EVPN_PACKETS=1
//! samples two cross-site tunnel paths per region in redundant mode.

#[path = "evpn/redundant.rs"]
mod redundant;
#[path = "evpn/tunnels.rs"]
mod tunnels;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::Platform;
use rsim_routing::bgp::{
    AdminValue, Asn, BaseBgp, BgpInput, BgpProcess, BgpResult, ConvergenceKind, Family, MacIp,
    RouteDistinguisher, RouteKey, Session, compute, compute_on, overlay_candidates, remote_macs,
};

use super::{Connected, LIVE, PEAK, measure, neighbor, out, reset_peak, setting};
use crate::end;

fn leaf(i: u32) -> String {
    format!("leaf-{i}")
}

fn router(i: u32) -> Ipv4Addr {
    Ipv4Addr::from(0x0a00_0001 + i)
}

fn tunnel(i: u32) -> Ipv4Addr {
    Ipv4Addr::from(0x0a01_0001 + i)
}

fn target(value: u32) -> AdminValue {
    AdminValue::As2 { asn: 65100, value }
}

fn rd(device: u32, value: u16) -> RouteDistinguisher {
    RouteDistinguisher(AdminValue::Ipv4 {
        addr: router(device),
        value,
    })
}

fn mac(id: u32) -> [u8; 6] {
    let [a, b, c, d] = id.to_be_bytes();
    [2, 0x5e, a, b, c, d]
}

struct Fabric {
    leaves: u32,
    tenants: u32,
    imports: u32,
    hosts: u32,
}

impl Fabric {
    fn input(&self) -> BgpInput {
        let mut input = BgpInput::default();
        for i in 0..self.leaves {
            let process = |vrf: &str| {
                BgpProcess::new(leaf(i), vrf, Some(Platform::Nxos), Asn(65100), router(i))
            };
            let mut p = process("default");
            let far = i ^ 1;
            p.neighbors.insert(
                router(far).into(),
                neighbor(router(far), 65100, router(i), Family::EvpnIpPrefix),
            );
            if i.is_multiple_of(2) {
                input.sessions.push(Session {
                    a: end(&leaf(i), "default", router(far)),
                    b: end(&leaf(far), "default", router(i)),
                });
            }
            for row in (i..self.hosts).step_by(self.leaves as usize) {
                let v = row / self.leaves % self.tenants;
                let prefix = Prefix::host(Ipv4Addr::from(0xc612_0000 + row).into());
                p.mac_ips.push(MacIp {
                    key: RouteKey::evpn_mac_ip(rd(i, 32777 + v as u16), prefix),
                    mac: mac(row),
                    vni: 10010 + v,
                    next_hop: Some(tunnel(i).into()),
                    route_targets: BTreeSet::from([target(10010 + v), target(50001 + v)]),
                    router_mac: Some(mac(100_000 + i)),
                    spans: vec![SourceSpan::new(&p.device, row + 1, row + 1)],
                });
            }
            input.processes.push(p);
            for v in 0..self.tenants {
                let mut t = process(&format!("tenant-{v}"));
                t.targets.rd = Some(rd(i, v as u16 + 1));
                t.targets.evpn_next_hop = Some(tunnel(i).into());
                t.targets.evpn_export.insert(target(50001 + v));
                for offset in 0..self.imports {
                    let source = (v + self.tenants - offset) % self.tenants;
                    t.targets.evpn_import.insert(target(50001 + source));
                }
                input.processes.push(t);
            }
        }
        input
    }

    fn verify(&self, label: &str, input: &BgpInput, result: &BgpResult, withdrawn: bool) {
        assert_eq!(result.worst, ConvergenceKind::Converged);
        let count = self.hosts - u32::from(withdrawn);
        assert_eq!(result.groups.len(), count as usize);
        assert_eq!(result.routes.keys().len(), (2 * count) as usize);
        let start = reset_peak();
        let now = Instant::now();
        let remotes = remote_macs(result, &input.processes);
        let remote_us = now.elapsed().as_micros();
        let now = Instant::now();
        let overlays = overlay_candidates(result, &input.processes);
        let overlay_us = now.elapsed().as_micros();
        let peak = PEAK.load(Ordering::Relaxed) - start;
        let held = LIVE.load(Ordering::Relaxed) - start;
        let bindings: usize = remotes.values().map(Vec::len).sum();
        let routes: usize = overlays.values().map(Vec::len).sum();
        out(format!(
            "{label} phase=projection withdrawn={withdrawn} bindings={bindings} imports={routes} remote_us={remote_us} overlay_us={overlay_us} peak_delta={peak} held_delta={held}"
        ));
        assert_eq!(bindings, count as usize);
        assert_eq!(routes, (count * self.imports) as usize);
        let mut expected = BTreeMap::new();
        let mut prefixes = BTreeMap::new();
        for row in u32::from(withdrawn)..self.hosts {
            let i = row % self.leaves;
            let source = row / self.leaves % self.tenants;
            expected.insert(mac(row), (i, source, row));
            let addr = Ipv4Addr::from(0xc612_0000 + row);
            for offset in 0..self.imports {
                let v = (source + offset) % self.tenants;
                prefixes.insert((Prefix::host(addr.into()), format!("tenant-{v}")), i);
            }
        }
        for (device, macs) in remotes {
            for binding in macs {
                let (i, source, row) = expected.remove(&binding.mac).unwrap();
                assert_eq!(device, leaf(i ^ 1));
                assert_eq!(binding.vni, 10010 + source);
                assert_eq!(binding.tunnel_end, Ok(tunnel(i).into()));
                assert_eq!(
                    binding.route_targets,
                    BTreeSet::from([target(10010 + source), target(50001 + source)])
                );
                assert!(
                    binding
                        .spans
                        .contains(&SourceSpan::new(leaf(i), row + 1, row + 1))
                );
            }
        }
        for ((device, vrf), candidates) in overlays {
            for c in candidates {
                let i = prefixes.remove(&(c.prefix, vrf.clone())).unwrap();
                assert_eq!(device, leaf(i ^ 1));
                assert_eq!(c.tunnel_ends, [std::net::IpAddr::V4(tunnel(i))]);
            }
        }
        assert!(expected.is_empty() && prefixes.is_empty());
    }
}

pub(super) fn run() {
    let devices = setting("RSIM_ROUTING_SPEAKERS", 10, 2, 300);
    let redundant = setting("RSIM_ROUTING_EVPN_REDUNDANT", 0, 0, 1) != 0;
    let leaves = if redundant {
        assert!(devices.is_multiple_of(10));
        devices / 10 * 8
    } else {
        devices
    };
    assert!(leaves.is_multiple_of(2));
    let tenants = setting("RSIM_ROUTING_VRFS", 4, 1, 16);
    let fabric = Fabric {
        leaves,
        tenants,
        imports: setting("RSIM_ROUTING_IMPORTS", 1, 0, tenants),
        hosts: setting("RSIM_ROUTING_ROWS", 100, 2, 25_000),
    };
    if redundant {
        return redundant::run(&fabric);
    }
    let input = fabric.input();
    let label = format!(
        "case=evpn devices={leaves} tenants={tenants} processes={} hosts={} imports={}",
        input.processes.len(),
        fabric.hosts,
        fabric.imports
    );
    let result = measure(&format!("{label} phase=base"), || {
        compute(&input, &Connected).unwrap()
    });
    fabric.verify(&label, &input, &result, false);
    let base = BaseBgp {
        input: &input,
        igp: &Connected,
        result: &result,
    };
    let mut edited = input.clone();
    edited.processes[0].mac_ips.remove(0);
    let held = measure(&format!("{label} phase=held"), || {
        compute_on(&edited, &Connected, &base).unwrap()
    });
    let full = measure(&format!("{label} phase=full"), || {
        compute(&edited, &Connected).unwrap()
    });
    fabric.verify(&label, &edited, &held, true);
    assert_eq!(held, full);
}
