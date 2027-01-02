use super::*;

fn fabric(rds: usize, prefixes: usize, open: bool) -> BgpInput {
    let rt: AdminValue = "65100:211".parse().unwrap();
    let mut input = BgpInput::default();
    for rd in 1..=rds {
        let device = format!("leaf-{rd}");
        let process = |vrf| {
            BgpProcess::new(
                &device,
                vrf,
                Some(Platform::Nxos),
                Asn(65100),
                v4(192, 0, 2, rd as u8),
            )
        };
        let mut tenant = process("tenant");
        tenant.targets.rd = Some(RouteDistinguisher(format!("65100:{rd}").parse().unwrap()));
        tenant.targets.advertise_evpn = true;
        tenant
            .targets
            .advertised_families
            .insert(Family::Ipv6Unicast);
        tenant.targets.evpn_next_hop = Some(ip4(192, 0, 2, rd as u8));
        tenant.targets.evpn_export.insert(rt);
        tenant.targets.import.insert(rt);
        for id in (rd - 1..prefixes).step_by(rds) {
            tenant.networks.push(crate::bgp::Network {
                key: RouteKey::unicast(format!("2001:db8:{id:x}::/48").parse().unwrap()),
                policy: None,
                spans: vec![SourceSpan::line(
                    format!("{device}/config"),
                    (id + 1) as u32,
                )],
            });
        }
        let mut empty = process("empty");
        empty.targets.export.insert(if open {
            rt
        } else {
            "65100:212".parse().unwrap()
        });
        input
            .processes
            .extend([process(DEFAULT_VRF), tenant, empty]);
    }
    input
}

fn verify_fabric(input: &BgpInput, prefixes: usize, keys: usize, rejected: usize, visits: usize) {
    let result = compute_admitted(
        input,
        &FlatIgp,
        &ComputeOptions::default(),
        None,
        true,
        || 1,
        WorkBudget {
            visits,
            bytes: DOMAIN_BYTES,
        },
    )
    .unwrap();
    assert_eq!(result.routes.keys().len(), keys);
    assert_eq!(result.groups.len(), prefixes);
    assert_eq!(
        result
            .groups
            .iter()
            .filter(|g| g.parts[0].method == Method::ResourceLimit)
            .count(),
        rejected
    );
    assert_eq!(result.affected.len(), keys / prefixes * rejected);
    let unknown = result
        .routes
        .iter()
        .filter(|(_, r)| matches!(r.as_ref(), RouteState::Unknown(_)))
        .count();
    assert_eq!((result.routes.len(), unknown), (prefixes * 2, rejected * 2));
    let rds = input.processes.len() / 3;
    let first = prefixes - rejected;
    let mut actual = BTreeSet::new();
    for (at, row) in result.routes.iter() {
        let k = result.routes.key(at).unwrap();
        let std::net::IpAddr::V6(ip) = k.prefix.addr() else {
            panic!("{k:?}")
        };
        let id = usize::from(ip.segments()[2]);
        assert!(id < prefixes);
        let rd = 1 + id % rds;
        let device = format!("leaf-{rd}");
        assert_eq!(result.routes.device(at).unwrap(), device);
        let vrf = result.routes.vrf(at).unwrap();
        let prefix: Prefix = format!("2001:db8:{id:x}::/48").parse().unwrap();
        let expected = match vrf {
            "tenant" => RouteKey::unicast(prefix),
            DEFAULT_VRF => RouteKey::evpn_ip_prefix(
                RouteDistinguisher(format!("65100:{rd}").parse().unwrap()),
                prefix,
            ),
            _ => panic!("{vrf}"),
        };
        assert_eq!(k, expected);
        assert!(actual.insert((id, vrf)));
        if id >= first {
            assert!(
                matches!(row.as_ref(),RouteState::Unknown(u) if u.reason==Reason::ResourceLimit && u.details.contains("prefix group admission")),
                "{k:?}: {row:?}"
            );
        } else {
            assert!(
                matches!(row.as_ref(), RouteState::Selected(_)),
                "{k:?}: {row:?}"
            );
        }
    }
    assert_eq!(actual.len(), 2 * prefixes);
    if rejected > 0 {
        assert!(result.affected.contains(&RouteKey::unicast(
            format!("2001:db8:{first:x}::/48").parse().unwrap()
        )));
    }
    let projection = installation(&result, input, true);
    assert_eq!(
        projection.overlay,
        overlay_candidates(&result, &input.processes)
    );
    assert_eq!(projection.macs, remote_macs(&result, &input.processes));
    assert_eq!(
        projection.unicast,
        install_candidates(&result, &input.processes)
    );
    // Every key of a rejected group is affected, including route
    // distinguishers that have no local installation in this fabric.
    let rejected_keys = result.routes.keys().iter().filter(|k| {
        let std::net::IpAddr::V6(ip) = k.prefix.addr() else {
            panic!("{k:?}")
        };
        usize::from(ip.segments()[2]) >= first
    });
    assert!(rejected_keys.eq(result.affected.iter()));
    let mut limited = BTreeSet::new();
    for ((device, vrf), candidates) in projection.unicast {
        for c in candidates {
            let Some((code, detail)) = c.route.unknown_code() else {
                continue;
            };
            let std::net::IpAddr::V6(ip) = c.prefix.addr() else {
                panic!("{c:?}")
            };
            let id = usize::from(ip.segments()[2]);
            assert_eq!(device, format!("leaf-{}", 1 + id % rds));
            assert_eq!(vrf, "tenant");
            assert_eq!(
                c.prefix,
                format!("2001:db8:{id:x}::/48").parse::<Prefix>().unwrap()
            );
            assert!(limited.insert(id), "duplicate limit for {}", c.prefix);
            assert_eq!(code, rsim_core::ReasonCode::RoutingBudget);
            assert!(detail.contains(UNEXAMINED));
            assert!(detail.contains(&format!("{device} {vrf} {}", c.prefix)));
            let source = SourceSpan::line(format!("{device}/config"), (id + 1) as u32);
            assert_eq!(c.route.spans.as_slice(), std::slice::from_ref(&source));
            let p = c.prefix;
            let fib = crate::install(vec![c], false);
            let (found, group) = fib.lookup(p.addr()).unwrap();
            assert_eq!(found, p);
            assert_eq!(
                group.unknown.as_ref().unwrap().0,
                rsim_core::ReasonCode::RoutingBudget
            );
            assert_eq!(fib.get(&p).unwrap().spans, [source]);
        }
    }
    assert!(limited.iter().copied().eq(first..prefixes), "{limited:?}");
    if prefixes == 64 && rejected == 1 {
        assert_eq!(limited, BTreeSet::from([63]));
        let p: Prefix = "2001:db8:3f::/48".parse().unwrap();
        let k = RouteKey::evpn_ip_prefix(RouteDistinguisher("65100:4".parse().unwrap()), p);
        assert!(result.affected.contains(&k));
        let row = result.routes.route("leaf-4", DEFAULT_VRF, &k).unwrap();
        assert!(
            matches!(row.as_ref(), RouteState::Unknown(u) if u.reason == Reason::ResourceLimit && u.details.contains("prefix group admission"))
        );
    }
}

#[test]
fn sparse_admission_matches_an_explicit_type_five_enumerator() {
    for open in [true, false] {
        let mut input = fabric(4, 64, open);
        let mut expected = BTreeSet::new();
        for p in &input.processes {
            for n in &p.networks {
                expected.insert(n.key);
                for target in &input.processes {
                    if let Some(rd) = target.targets.rd
                        && (open || p.device == target.device)
                    {
                        expected.insert(RouteKey::evpn_ip_prefix(rd, n.key.prefix));
                    }
                }
            }
        }
        let width = if open { 5 } else { 2 };
        assert_eq!(expected.len(), 64 * width);
        for _ in 0..2 {
            let (sparse, _) = Net::sparse(&input, &FlatIgp).unwrap();
            assert_eq!(sparse.key_list.len(), if open { 64 } else { 128 });
            let (full, groups, admitted) =
                plan_groups(&input, &FlatIgp, &mut WorkBudget::default()).unwrap();
            assert!(admitted.iter().all(|v| *v));
            assert!(full.key_list.iter().eq(expected.iter()));
            assert_eq!(groups, key_groups(&full));
            for (visits, rejected) in [
                (0, 64),
                (64 * width - 1, 1),
                (64 * width, 0),
                (64 * width + 1, 0),
            ] {
                verify_fabric(&input, 64, expected.len(), rejected, visits);
            }
            input.processes.reverse();
        }
    }
}

#[test]
fn storage_limits_reject_overflow_without_consuming_any_visit() {
    use super::super::admission::result_bytes;
    for (keys, groups, rejected) in [(usize::MAX, 0, 0), (0, usize::MAX, 0), (0, 0, usize::MAX)] {
        assert_eq!(
            result_bytes(keys, groups, rejected),
            Err(InputError::ResultLimit)
        );
    }
    let limit = 2 * DOMAIN_BYTES / (4 * size_of::<RouteKey>() + size_of::<u32>());
    assert!(result_bytes(limit, 0, 0).is_ok());
    assert_eq!(result_bytes(limit + 1, 0, 0), Err(InputError::ResultLimit));
    let input = fabric(100, 30000, true);
    let mut jobs = WorkBudget::default();
    assert!(matches!(
        plan_groups(&input, &FlatIgp, &mut jobs),
        Err(InputError::ResultLimit)
    ));
    assert_eq!(jobs.visits, DOMAIN_VISITS);
    assert_eq!(jobs.bytes, DOMAIN_BYTES);
    let mut budget = RoundBudget::default();
    let options = ComputeOptions::default();
    assert_eq!(
        budget.compute(&input, &FlatIgp, &options, None),
        Err(InputError::ResultLimit)
    );
    assert_eq!(budget.storage_error(), Some(&InputError::ResultLimit));
    // A later small transition cannot hide the failed predecessor.
    assert_eq!(
        budget.compute(&BgpInput::default(), &FlatIgp, &options, None),
        Err(InputError::ResultLimit)
    );
}

#[test]
fn installation_preserves_distinct_causes_without_inventing_sources() {
    use rsim_core::ReasonCode::{IncompleteTable, RoutingBudget, RoutingCycle, RoutingInternal};
    let mut input = fabric(1, 2, false);
    let mut result = compute(&input, &FlatIgp).unwrap();
    let at = result
        .routes
        .at(
            "leaf-1",
            "tenant",
            &RouteKey::unicast("2001:db8::/48".parse().unwrap()),
        )
        .unwrap();
    for (reason, expected) in [
        (Reason::Internal, RoutingInternal),
        (Reason::ResourceLimit, RoutingBudget),
        (Reason::NoConvergence, RoutingCycle),
        (Reason::AlternativesNotCollected, IncompleteTable),
        (Reason::PolicyClauseNotEvaluated, IncompleteTable),
    ] {
        result.routes.set(
            at,
            RouteState::Unknown(Unknown::new(reason, "test component")),
        );
        let selected = installation(&result, &input, false);
        let route = &selected.unicast[&("leaf-1".into(), "tenant".into())][0].route;
        let (code, detail) = route.unknown_code().unwrap();
        assert_eq!(code, expected);
        assert!(detail.contains(reason.text()) && detail.contains("test component"));
        if expected != IncompleteTable {
            assert_eq!(route.spans, [SourceSpan::line("leaf-1/config", 1)]);
        }
    }
    result.routes.set(
        at,
        RouteState::Unknown(Unknown::new(Reason::ResourceLimit, "domain bytes")),
    );
    for process in &mut input.processes {
        process.networks.clear();
    }
    let selected = installation(&result, &input, false);
    let route = &selected.unicast[&("leaf-1".into(), "tenant".into())][0].route;
    assert!(route.spans.is_empty());
    assert!(
        route
            .unknown_code()
            .unwrap()
            .1
            .contains("leaf-1 tenant 2001:db8::/48")
    );
}

#[test]
#[ignore = "serial release check of the million-key EVPN admission boundary"]
fn million_key_type_five_admission_and_exhausted_budget() {
    for (rds, open, visits, rejected) in [
        (100, false, DOMAIN_VISITS, 0),
        (99, true, DOMAIN_VISITS, 0),
        (100, true, DOMAIN_VISITS, 100),
        (100, true, 0, 10000),
    ] {
        let input = fabric(rds, 10000, open);
        verify_fabric(
            &input,
            10000,
            if open { (rds + 1) * 10000 } else { 20000 },
            rejected,
            visits,
        );
    }
}
