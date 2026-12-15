//! Each region has four leaves per site and a reflector at each site.
//! The leaves have one iBGP session to each reflector. Losing the first
//! reflector in each region must preserve the remote tunnel endpoints.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::Platform;
use rsim_routing::bgp::{
    Asn, BaseBgp, BgpInput, BgpProcess, BgpResult, ConvergenceKind, Family, RouteKey, RouteState,
    Session, compute, compute_on, overlay_candidates, remote_macs,
};

use super::{
    Connected, Fabric, LIVE, PEAK, end, leaf, mac, measure, neighbor, out, rd, reset_peak, router,
    setting, target, tunnel,
};

fn reflector(index: u32) -> String {
    format!("rr-{index}")
}

fn address(index: u32) -> Ipv4Addr {
    Ipv4Addr::from(0x0a02_0001 + index)
}

fn input(fabric: &Fabric) -> BgpInput {
    let mut input = fabric.input();
    input.sessions.clear();
    for p in &mut input.processes {
        p.neighbors.clear();
    }
    for index in 0..fabric.leaves / 4 {
        let mut rr = BgpProcess::new(
            reflector(index),
            "default",
            Some(Platform::Nxos),
            Asn(65100),
            address(index),
        );
        let start = index / 2 * 8;
        for i in start..start + 8 {
            let p = &mut input.processes[(i * (fabric.tenants + 1)) as usize];
            assert_eq!(p.device, leaf(i));
            assert_eq!(p.vrf, "default");
            let family = Family::EvpnIpPrefix;
            p.neighbors.insert(
                address(index).into(),
                neighbor(address(index), 65100, router(i), family),
            );
            let mut client = neighbor(router(i), 65100, address(index), family);
            client.route_reflector_client = true;
            rr.neighbors.insert(router(i).into(), client);
            input.sessions.push(Session {
                a: end(&rr.device, "default", router(i)),
                b: end(&p.device, "default", address(index)),
            });
        }
        input.processes.push(rr);
    }
    input
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Both,
    Backup,
    Withdrawn,
}

fn verify(fabric: &Fabric, label: &str, input: &BgpInput, result: &BgpResult, stage: Stage) {
    assert_eq!(result.worst, ConvergenceKind::Converged);
    assert!(result.affected.is_empty());
    let first = u32::from(stage == Stage::Withdrawn);
    let count = fabric.hosts - first;
    let backup = u32::from(stage != Stage::Both);
    assert_eq!(result.groups.len(), count as usize);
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
    let imports: usize = overlays.values().map(Vec::len).sum();
    out(format!(
        "{label} phase=projection bindings={bindings} imports={imports} remote_us={remote_us} overlay_us={overlay_us} peak_delta={peak} held_delta={held}"
    ));
    // Per host, seven other leaves and each live reflector receive the
    // binding. Only the leaves have tenants that can import the IP route.
    assert_eq!(bindings, (count * (9 - backup)) as usize);
    assert_eq!(imports, (count * 7 * fabric.imports) as usize);
    let mut seen = BTreeMap::<String, BTreeSet<u32>>::new();
    for (device, macs) in remotes {
        let observed = seen.entry(device.clone()).or_default();
        for binding in macs {
            let [_, _, a, b, c, d] = binding.mac;
            let row = u32::from_be_bytes([a, b, c, d]);
            assert!((first..fabric.hosts).contains(&row));
            let i = row % fabric.leaves;
            let source = row / fabric.leaves % fabric.tenants;
            let rr = i / 8 * 2;
            let prefix = Prefix::host(Ipv4Addr::from(0xc612_0000 + row).into());
            assert_eq!(binding.mac, mac(row));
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
            assert!(observed.insert(row));
            if device == reflector(rr + 1) || (backup == 0 && device == reflector(rr)) {
                continue;
            }
            let j: u32 = device.strip_prefix("leaf-").unwrap().parse().unwrap();
            assert_ne!(i, j);
            assert_eq!(i / 8, j / 8);
            let mut key = RouteKey::evpn_mac_ip(rd(i, 32777 + source as u16), prefix);
            key.binding = Some((0, mac(row)));
            let route = result.routes.route(&device, "default", &key).unwrap();
            let RouteState::Selected(s) = &*route else {
                panic!("{device} {row}: {route:?}")
            };
            // Equal originator and cluster length leave the lower peer
            // address as the tie-breaker when both sessions are present.
            assert_eq!(s.best.peer.address, Some(address(rr + backup).into()));
            assert_eq!(s.best.originator_id, Some(router(i)));
            assert_eq!(s.best.cluster_list, [address(rr + backup)]);
        }
    }
    for ((device, vrf), candidates) in &overlays {
        assert!(device.starts_with("leaf-"));
        let mut prefixes = BTreeSet::new();
        let tenant: u32 = vrf.strip_prefix("tenant-").unwrap().parse().unwrap();
        assert!(tenant < fabric.tenants);
        for c in candidates {
            assert!(prefixes.insert(c.prefix));
            let IpAddr::V4(addr) = c.prefix.addr() else {
                panic!("unexpected address family")
            };
            let row = u32::from(addr).checked_sub(0xc612_0000).unwrap();
            assert!((first..fabric.hosts).contains(&row));
            assert_eq!(c.prefix.len(), 32);
            assert!(seen[device].contains(&row));
            let source = row / fabric.leaves % fabric.tenants;
            assert!((tenant + fabric.tenants - source) % fabric.tenants < fabric.imports);
            let i = row % fabric.leaves;
            assert_eq!(c.tunnel_ends, [IpAddr::V4(tunnel(i))]);
            assert!(
                c.spans
                    .contains(&SourceSpan::new(leaf(i), row + 1, row + 1))
            );
        }
    }
    if setting("RSIM_ROUTING_EVPN_PACKETS", 0, 0, 1) != 0 {
        super::tunnels::samples(fabric, label, result, &overlays, stage == Stage::Withdrawn);
    }
}

pub(super) fn run(fabric: &Fabric) {
    let original = input(fabric);
    assert_eq!(original.sessions.len(), (fabric.leaves * 2) as usize);
    let label = format!(
        "case=evpn redundant=true devices={} tenants={} processes={} hosts={} imports_per_tenant={}",
        fabric.leaves / 8 * 10,
        fabric.tenants,
        original.processes.len(),
        fabric.hosts,
        fabric.imports
    );
    let result = measure(&format!("{label} stage=Both phase=base"), || {
        compute(&original, &Connected).unwrap()
    });
    verify(
        fabric,
        &format!("{label} stage=Both"),
        &original,
        &result,
        Stage::Both,
    );
    let base = BaseBgp {
        input: &original,
        igp: &Connected,
        result: &result,
    };
    let mut edited = original.clone();
    let lost: BTreeSet<_> = (0..fabric.leaves / 8).map(|p| reflector(p * 2)).collect();
    edited.sessions.retain(|s| !lost.contains(&s.a.device));
    assert_eq!(edited.sessions.len(), fabric.leaves as usize);
    for stage in [Stage::Backup, Stage::Withdrawn] {
        if stage == Stage::Withdrawn {
            assert_eq!(edited.processes[0].mac_ips.remove(0).mac, mac(0));
        }
        let case = format!("{label} stage={stage:?}");
        let full = || {
            measure(&format!("{case} phase=full"), || {
                compute(&edited, &Connected).unwrap()
            })
        };
        let held = || {
            measure(&format!("{case} phase=held"), || {
                compute_on(&edited, &Connected, &base).unwrap()
            })
        };
        let (held, full) = if setting("RSIM_ROUTING_FULL_FIRST", 0, 0, 1) == 1 {
            let fresh = full();
            (held(), fresh)
        } else {
            (held(), full())
        };
        assert!(held == full, "{case} held and full results differ");
        if setting("RSIM_ROUTING_EVPN_PACKETS", 0, 0, 1) != 0 {
            let routes = overlay_candidates(&full, &edited.processes);
            super::tunnels::samples(
                fabric,
                &format!("{case} source=full"),
                &full,
                &routes,
                stage == Stage::Withdrawn,
            );
        }
        drop(full);
        verify(
            fabric,
            &format!("{case} source=held"),
            &edited,
            &held,
            stage,
        );
    }
}
