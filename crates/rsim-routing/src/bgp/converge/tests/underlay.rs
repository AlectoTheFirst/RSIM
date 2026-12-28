use super::*;

struct Pending;

impl IgpView for Pending {
    fn resolve(&self, _: &str, _: &str, _: IpAddr) -> Resolution {
        Resolution::Unknown("tunnel route pending".into())
    }

    fn network_route(&self, _: &str, _: &str, _: Prefix) -> crate::bgp::NetworkRoute {
        crate::bgp::NetworkRoute::Absent
    }
}

fn allowance(b: &RoundBudget) -> (usize, usize) {
    (b.0.visits, b.0.bytes)
}

#[test]
fn pending_hosts_consume_the_full_allowance_without_copying_a_route() {
    let input = evpn_classes::fabric();
    let options = ComputeOptions::default();
    let mut budget = RoundBudget::default();
    let mut full = RoundBudget::default();
    let reference = full.compute(&input, &Pending, &options, None).unwrap();
    let count = budget.underlay(&input, &Pending, &options, |probe, deferred| {
        assert_eq!(probe.groups.len(), 1);
        assert!(
            probe
                .routes
                .keys()
                .iter()
                .all(|k| !deferred.contains(&k.prefix))
        );
        assert_eq!(reference.groups.len(), probe.groups.len() + deferred.len());
        Some(deferred.len())
    });
    assert_eq!(count, Some(3));
    assert_eq!(allowance(&budget), allowance(&full));
    let complete = budget.compute(&input, &FlatIgp, &options, None).unwrap();
    assert_eq!(
        complete,
        compute_classes(&input, &FlatIgp, &options, None, false).unwrap()
    );
}

#[test]
fn a_declined_retry_or_short_budget_leaves_every_group_for_the_full_solve() {
    let input = evpn_classes::fabric();
    let opts = ComputeOptions::default();
    for visits in [1, DOMAIN_VISITS] {
        let mut budget = RoundBudget::default();
        budget.0.visits = visits;
        let initial = allowance(&budget);
        assert_eq!(
            budget.underlay(&input, &Pending, &opts, |_, _| None::<()>),
            None
        );
        assert_eq!(
            budget.underlay(&input, &FlatIgp, &opts, |_, _| Some(())),
            None
        );
        assert_eq!(allowance(&budget), initial);
        let mut expected = RoundBudget::default();
        expected.0.visits = visits;
        assert_eq!(
            budget.compute(&input, &Pending, &opts, None),
            expected.compute(&input, &Pending, &opts, None)
        );
    }
}

#[test]
fn independent_origins_and_competing_bindings_stay_in_the_probe() {
    let mut input = evpn_classes::fabric();
    let p = &mut input.processes[0];
    let first = p.mac_ips[0].key.prefix;
    p.networks.push(crate::bgp::process::Network {
        key: RouteKey::unicast(first),
        policy: None,
        spans: Vec::new(),
    });
    let mut other = p.mac_ips[1].clone();
    let second = other.key.prefix;
    other.mac[4] = 9;
    other.key.binding = None;
    p.mac_ips.push(other);
    let mut budget = RoundBudget::default();
    let count = budget.underlay(
        &input,
        &Pending,
        &ComputeOptions::default(),
        |probe, deferred| {
            for prefix in [first, second] {
                assert!(probe.routes.keys().iter().any(|k| k.prefix == prefix));
                assert!(!deferred.contains(&prefix));
            }
            Some(deferred.len())
        },
    );
    assert_eq!(count, Some(1));
}

#[test]
fn observed_imports_share_only_with_the_same_next_hop() {
    let mut input = evpn_classes::fabric();
    for (i, m) in input.processes[0].mac_ips.iter().enumerate() {
        input.observed.push(Observed {
            device: "r2".into(),
            vrf: "tenant".into(),
            key: RouteKey::unicast(m.key.prefix),
            peers: BTreeSet::new(),
            next_hops: [ip4(203, 0, 113, if i == 3 { 9 } else { 1 })].into(),
        });
    }
    let different = input.observed[3].key;
    let mut budget = RoundBudget::default();
    let count = budget.underlay(
        &input,
        &Pending,
        &ComputeOptions::default(),
        |probe, deferred| {
            assert!(probe.routes.keys().contains(&different));
            assert!(!deferred.contains(&different.prefix));
            Some(deferred.len())
        },
    );
    assert_eq!(count, Some(2));
    assert_eq!(input.observed.len(), 4);
    let result = budget
        .compute(&input, &FlatIgp, &ComputeOptions::default(), None)
        .unwrap();
    assert_eq!(
        result,
        compute_classes(&input, &FlatIgp, &ComputeOptions::default(), None, false).unwrap()
    );
}
