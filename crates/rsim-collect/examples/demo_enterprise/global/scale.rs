//! Extra hosts and their network attachments for the global demo.
use super::*;

pub(crate) fn population(count: &str) -> std::io::Result<[usize; 9]> {
    // Site totals include the named hosts used by the global flow queries.
    match count {
        "100" => Ok([25, 25, 20, 8, 7, 4, 4, 4, 3]),
        "1000" => Ok([250, 250, 200, 75, 75, 38, 38, 37, 37]),
        "10000" => Ok([2500, 2500, 2000, 750, 750, 375, 375, 375, 375]),
        "50000" => Ok([12500, 12500, 10000, 3750, 3750, 1875, 1875, 1875, 1875]),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected --endpoints 100, 1000, 10000 or 50000",
        )),
    }
}

pub(super) fn expand(b: &mut Builder, counts: [usize; 9]) {
    let mut extra = counts;
    for h in &b.e.hosts {
        extra[b.e.devs[h.dev].site] -= 1;
    }
    for (site, n) in extra.into_iter().enumerate() {
        if site < 2 {
            servers(b, site, n);
        } else {
            users(b, site, n);
        }
    }
    assert_eq!(b.e.hosts.len(), counts.iter().sum::<usize>());
}

fn devices(b: &Builder, site: usize, role: Role) -> Vec<usize> {
    b.e.devs
        .iter()
        .enumerate()
        .filter(|(_, d)| d.site == site && d.role == role)
        .map(|(i, _)| i)
        .collect()
}

/// Add a VLAN to the two ends of a vPC or campus peer link.
fn extend_peer(dev: &mut Dev, vlan: u16) {
    for i in &mut dev.ifaces {
        if let Mode::Member(_, ids) | Mode::PortChannel(ids) = &mut i.mode {
            ids.push(vlan);
        }
    }
}

/// Each role has eight spare /24s before the next role. Each subnet
/// has one hypervisor uplink and the anycast gateway on both leaves.
fn servers(b: &mut Builder, dc: usize, count: usize) {
    const GUESTS: usize = 224;
    let leaves = devices(b, dc, Role::Leaf);
    let borders = devices(b, dc, Role::Border);
    let roles = PAIRS.iter().map(|p| p.len()).sum::<usize>();
    assert!(count <= roles * 8 * GUESTS, "no spare guest subnet");
    let mut role = 0;
    for (pair, segments) in PAIRS.iter().enumerate() {
        let pair = &leaves[2 * pair..2 * pair + 2];
        for &(base, label, vrf, second, offset, _) in *segments {
            let guests = count / roles + usize::from(role < count % roles);
            for group in 0..guests.div_ceil(GUESTS) {
                let step = u8::try_from(group + 1).unwrap();
                assert!(step <= 8);
                let subnet = third(dc, offset + step);
                let vlan = base + u16::from(step);
                let desc = format!("{label}-{step}");
                for &leaf in pair {
                    let dev = &mut b.e.devs[leaf];
                    dev.vlans.push(Vlan {
                        id: vlan,
                        name: desc.clone(),
                        vni: Some(u32::from(sc(dc)) * 10000 + u32::from(vlan)),
                    });
                    extend_peer(dev, vlan);
                    let i = b.add(
                        leaf,
                        Iface::new(&format!("Vlan{vlan}"), &desc, Mode::Svi(vlan)),
                    );
                    i.addr = Some((ip(10, second, subnet, 1), 24));
                    i.vrf = vrf.into();
                    i.anycast = true;
                }
                if label == "DB" {
                    for &bl in &borders {
                        let acl = b.e.devs[bl]
                            .acls
                            .iter_mut()
                            .find(|a| a.name == "WAN-IN")
                            .unwrap();
                        acl.entries.insert(
                            acl.entries.len() - 1,
                            (
                                10 + u32::from(step),
                                format!("deny tcp any 10.{second}.{subnet}.0/24 eq 5432"),
                            ),
                        );
                    }
                }
                let leaf = pair[(role + group) % 2];
                let used = b.e.devs[leaf]
                    .ifaces
                    .iter()
                    .filter(|i| matches!(i.mode, Mode::Access(_)))
                    .count();
                assert!(used < 48);
                let port = format!("Ethernet1/{}", used + 1);
                let uplink = format!("{}-hv-{vlan}", SITES[dc]);
                b.add(leaf, Iface::new(&port, &uplink, Mode::Access(vlan)))
                    .speed = 25_000;
                for h in 0..GUESTS.min(guests - group * GUESTS) {
                    let last = 20 + u8::try_from(h).unwrap();
                    let host = format!("{}-vm-{vlan}-{last}", SITES[dc]);
                    b.host(&host, ip(10, second, subnet, last), leaf, &port, vlan);
                }
            }
            role += 1;
        }
    }
}

fn trunk(b: &mut Builder, a: (usize, String), z: (usize, String), ids: &[u16]) {
    let (left, right) = (name(b, a.0), name(b, z.0));
    b.add(a.0, Iface::new(&a.1, &right, Mode::Trunk(ids.to_vec())));
    b.add(z.0, Iface::new(&z.1, &left, Mode::Trunk(ids.to_vec())));
    b.link(a.0, &a.1, z.0, &z.1);
}

/// London has two HSRP cores. Each other site has one routed switch.
fn gateway(b: &mut Builder, cores: &[usize], vlan: u16, second: u8, subnet: u8) {
    for (k, &core) in cores.iter().enumerate() {
        let addr = |last| ip(10, second, subnet, last);
        vlans(b, core, &[(vlan, &format!("USERS-{vlan}"))]);
        let i = b.add(
            core,
            Iface::new(&format!("Vlan{vlan}"), "USERS", Mode::Svi(vlan)),
        );
        if cores.len() == 1 {
            i.addr = Some((addr(1), 24));
        } else {
            let peer = u8::try_from(k).unwrap();
            i.addr = Some((addr(2 + peer), 24));
            i.hsrp = Some(Hsrp {
                group: vlan,
                vip: addr(1),
                active: k == 0,
                priority: 110 - 10 * u16::from(peer),
                peer: addr(3 - peer),
            });
            extend_peer(&mut b.e.devs[core], vlan);
        }
    }
}

/// Each distribution switch serves up to eight /24s. Each /24 has
/// five 48-port access switches. Only the last switch can be partial.
fn users(b: &mut Builder, site: usize, count: usize) {
    const PORTS: usize = 48;
    const PER_VLAN: usize = 5 * PORTS;
    const PER_DIST: usize = 8;
    let n = SITES[site];
    let cores = devices(b, site, if site == 2 { Role::Core } else { Role::Branch });
    let second = match site {
        2 => 10,
        3 => 21,
        4 => 22,
        _ => 100,
    };
    // Branches share 10.100/16 and each gets a separate block of 8 /24s.
    let first = 32 + 8 * u8::try_from(site.saturating_sub(5)).unwrap();
    let subnets = count.div_ceil(PER_VLAN);
    for start in (0..subnets).step_by(PER_DIST) {
        let group = start / PER_DIST;
        let dist = b.dev(
            &format!("{n}-dist{}", group + 1),
            Os::Iosxe,
            Role::Access,
            site,
            "C9500-48Y4C",
        );
        b.mgmt(dist, "GigabitEthernet0/0", "Mgmt-vrf");
        let ids: Vec<_> = (start..subnets.min(start + PER_DIST))
            .map(|s| 200 + u16::try_from(s).unwrap())
            .collect();
        for (k, &core) in cores.iter().enumerate() {
            let down = if site == 2 {
                format!("TenGigabitEthernet1/0/{}", 20 + group)
            } else {
                format!("TenGigabitEthernet1/1/{}", 3 + group)
            };
            let up = format!("TenGigabitEthernet1/0/{}", 47 + k);
            trunk(b, (core, down), (dist, up.clone()), &ids);
        }
        for (j, &vlan) in ids.iter().enumerate() {
            let s = start + j;
            let subnet = first + u8::try_from(s).unwrap();
            let label = format!("USERS-{vlan}");
            gateway(b, &cores, vlan, second, subnet);
            vlans(b, dist, &[(vlan, &label)]);
            let hosts = PER_VLAN.min(count - s * PER_VLAN);
            for a in 0..hosts.div_ceil(PORTS) {
                let an = format!("{n}-access{}", 5 * s + a + 1);
                let acc = b.dev(&an, Os::Iosxe, Role::Access, site, "C9300-48P");
                b.mgmt(acc, "GigabitEthernet0/0", "Mgmt-vrf");
                vlans(b, acc, &[(vlan, &label)]);
                let down = format!("TenGigabitEthernet1/0/{}", 5 * j + a + 1);
                trunk(
                    b,
                    (dist, down),
                    (acc, "TenGigabitEthernet1/1/1".into()),
                    &[vlan],
                );
                for p in 0..PORTS.min(hosts - a * PORTS) {
                    let port = format!("GigabitEthernet1/0/{}", p + 1);
                    let host = format!("{an}-pc{}", p + 1);
                    let last = 10 + u8::try_from(a * PORTS + p).unwrap();
                    b.add(acc, Iface::new(&port, &host, Mode::Access(vlan)))
                        .speed = 1000;
                    b.host(&host, ip(10, second, subnet, last), acc, &port, vlan);
                }
            }
        }
    }
}
