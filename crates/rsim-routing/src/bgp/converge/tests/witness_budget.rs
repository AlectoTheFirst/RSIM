use super::*;

/// Each leaf rejects either update because its own AS appears in the
/// path. The sender still has to compute both sets of wire advertisements.
fn outward(count: u8) -> BgpInput {
    let mut input = tie(&[("203.0.113.0/24", ip4(192, 0, 2, 1))]);
    input.observed.clear();
    input.processes[0].options.maximum_paths_ebgp = Some(1);
    for n in 1..=count {
        let local = ip4(198, 51, 100, 2 * n - 1);
        let remote = ip4(198, 51, 100, 2 * n);
        let name = format!("z{n}");
        let mut leaf = BgpProcess::new(
            &name,
            DEFAULT_VRF,
            Some(Platform::Iosxe),
            Asn(64500),
            v4(10, 0, 1, n),
        );
        for (router, neighbor, asn, source) in [
            (&mut input.processes[0], remote, 64500, local),
            (&mut leaf, local, 65000, remote),
        ] {
            let mut peer = Neighbor::new(neighbor, Asn(asn));
            peer.local_address = Some(source);
            peer.subnet = crate::bgp::PeerSubnet::Unconnected;
            router.neighbors.insert(neighbor, peer);
        }
        input.processes.push(leaf);
        input.sessions.push(Session {
            a: SessionEnd {
                device: "r1".into(),
                vrf: DEFAULT_VRF.into(),
                neighbor: remote,
            },
            b: SessionEnd {
                device: name,
                vrf: DEFAULT_VRF.into(),
                neighbor: local,
            },
        });
    }
    input
}

#[test]
fn residual_witness_allowance_includes_all_rejected_wire_effects_before_retention() {
    for count in [0, 48] {
        let input = outward(count);
        let key = input.seeds[0].key;
        let net = Net::new(&input, &FlatIgp).unwrap();
        let g = Group::new(&net, &BTreeSet::from([key]));
        let dom = domains(&g, &readers_graph(&g));
        let sender = g.index[&(0, key)];
        assert_eq!(g.outlinks[sender].len(), count as usize);
        let mut fixed = vec![Some(BestPath::None); g.vars.len()];
        fixed[sender] = None;
        let run =
            |mut scans| search_residual(&g, &[sender], &fixed, &dom, SEARCH_STEP_LIMIT, &mut scans);
        let complete = run(UNIT_SCAN_LIMIT);
        assert_eq!(complete.resource, None);
        assert_eq!(complete.distinct.len(), 2);
        for pick in &complete.distinct {
            for &link in &g.outlinks[sender] {
                assert!(matches!(g.sent(link, sender, &pick[0]), Offer::Path(_)));
                assert_eq!(g.transfer(link, sender, &pick[0]), Offer::None);
            }
        }
        let small = run(32);
        if count == 0 {
            assert_eq!(small.distinct, complete.distinct);
        } else {
            assert_eq!(small.resource, Some("residual outcome witnesses"));
            assert!(small.distinct.is_empty());
            assert!(!small.limited);
            assert_eq!(run(UNIT_SCAN_LIMIT).distinct, complete.distinct);
        }
    }
}

#[test]
fn residual_witness_bytes_are_shared_across_retries_and_include_path_payloads() {
    let mut previous = 0;
    for count in [0, 3, 48] {
        let input = outward(count);
        let net = Net::new(&input, &FlatIgp).unwrap();
        let g = Group::new(&net, &BTreeSet::from([input.seeds[0].key]));
        let dom = domains(&g, &readers_graph(&g));
        let sender = g.index[&(0, input.seeds[0].key)];
        let mut fixed = vec![Some(BestPath::None); g.vars.len()];
        fixed[sender] = None;
        let run = |budget: &mut WitnessBudget| {
            bounded_search(&g, &[sender], &fixed, &dom, SEARCH_STEP_LIMIT, budget)
        };
        let mut full = WitnessBudget::default();
        let expected = run(&mut full);
        assert_eq!(expected.distinct.len(), 2);
        let bytes = DOMAIN_BYTES - full.bytes;
        // Each choice retains the picked and installed path (one AS),
        // plus one two-AS advertisement per leaf, including rejected updates.
        let payload = size_of::<BgpAttr>() + size_of::<crate::bgp::AsSegment>() + size_of::<Asn>();
        let fixed = size_of::<OutcomeRow>()
            + size_of::<OutcomeKey>()
            + size_of::<Vec<BestPath>>()
            + size_of::<BestPath>()
            + size_of::<BgpPath>()
            + 2 * payload;
        let wire = size_of::<BestPath>() + payload + size_of::<Asn>();
        assert_eq!(bytes, 2 * (fixed + usize::from(count) * wire));
        assert!(bytes > previous);
        assert!(bytes > 2 * count as usize * (size_of::<BestPath>() + size_of::<BgpAttr>()));
        previous = bytes;
        for allowance in [bytes - 1, bytes, bytes + 1] {
            let mut budget = WitnessBudget {
                visits: UNIT_SCAN_LIMIT,
                bytes: allowance,
            };
            let result = run(&mut budget);
            assert!(!result.limited);
            if allowance < bytes {
                assert_eq!(result.resource, Some(RESIDUAL_WITNESSES));
                assert!(result.distinct.is_empty());
            } else {
                assert_eq!(result.distinct, expected.distinct);
                assert_eq!(budget.bytes, allowance - bytes);
                let retry = run(&mut budget);
                assert_eq!(retry.resource, Some(RESIDUAL_WITNESSES));
                assert!(retry.distinct.is_empty());
            }
        }
        assert_eq!(
            run(&mut WitnessBudget::default()).distinct,
            expected.distinct
        );
    }
}

#[test]
fn global_replay_abbreviates_examples_without_losing_counts_or_unrelated_routes() {
    // Five independent binary choices. At the first speaker the two
    // alternatives also have distinct wire effects rejected by three leaves.
    let mut input = outward(3);
    for device in ["side1", "side2", "side3", "side4", "isolated"] {
        let mut speaker = input.processes[0].clone();
        speaker.device = device.into();
        let count = if device == "isolated" { 1 } else { 2 };
        for i in 0..count {
            let mut seed = input.seeds[i].clone();
            seed.device = device.into();
            input.seeds.push(seed);
        }
        input.processes.push(speaker);
    }
    let net = Net::new(&input, &FlatIgp).unwrap();
    let keys = BTreeSet::from([input.seeds[0].key]);
    let g = Group::new(&net, &keys);
    let isolated = net
        .procs
        .iter()
        .position(|p| p.device == "isolated")
        .unwrap();
    let known = route_at(&g, g.index[&(isolated, input.seeds[0].key)]);
    let run = |bytes| {
        let mut events = Vec::new();
        let (group, rows) = solve_group_with_replay(
            &net,
            0,
            &keys,
            &ComputeOptions {
                limit: SEARCH_STEP_LIMIT,
                round_events: false,
            },
            &mut events,
            (usize::MAX, DomainBudget::default(), bytes),
            |_| {},
        );
        assert_eq!(group.outcome_count(), Some(32));
        assert_eq!(group.parts.iter().filter(|p| p.outcomes == 2).count(), 5);
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Search {
                outcomes: 32,
                result: ConvergenceKind::MultipleStableOutcomes,
                ..
            }
        )));
        assert!(
            matches!(rows.get(&known), Some(RouteState::Selected(s)) if s.best.next_hop == input.seeds[0].path.next_hop)
        );
        let Convergence::MultipleStableOutcomes { outcomes } = group.convergence else {
            panic!("lost exact count")
        };
        (rows, outcomes)
    };
    let (expected, complete) = run(DOMAIN_BYTES);
    assert_eq!(complete.len(), 32);
    let (rows, empty) = run(0);
    assert_eq!(rows, expected);
    assert!(
        empty.is_empty(),
        "{} examples with zero capacity",
        empty.len()
    );
    // Discover the size of one complete example independently of the
    // target pointer width and the current shape of a path.
    let mut low = 0;
    let mut high = DOMAIN_BYTES;
    while low + 1 < high {
        let mid = low + (high - low) / 2;
        if run(mid).1.is_empty() {
            low = mid;
        } else {
            high = mid;
        }
    }
    for bytes in [high - 1, high, high + 1, high * 4, DOMAIN_BYTES] {
        let (rows, samples) = run(bytes);
        assert_eq!(rows, expected);
        let count = (bytes / high).min(32);
        assert_eq!(samples.as_slice(), &complete[..count]);
    }
}
