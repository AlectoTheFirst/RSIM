//! Classification is optional. When the prefix-list product exhausts
//! its allowance the remaining groups still have their full solver budget.
use super::*;
use crate::bgp::{Network, PrefixList, PrefixListEntry};

#[test]
fn classification_stops_before_an_unbounded_prefix_list_product() {
    let mut input = chain(&[]);
    let origin = &mut input.processes[0];
    let ignored: Prefix = "203.0.113.0/24".parse().unwrap();
    let entries = (0..2048)
        .map(|i| PrefixListEntry::new(i, true, ignored, None, None, None))
        .collect();
    origin
        .policy
        .prefix_lists
        .insert("UNUSED".into(), PrefixList::new(entries));
    for n in 0..512u32 {
        origin.networks.push(Network {
            key: RouteKey::unicast(Prefix::new(ip4(10, 0, (n >> 8) as u8, n as u8), 32)),
            policy: None,
            spans: vec![SourceSpan::line("origins", n + 1)],
        });
    }
    let opts = ComputeOptions {
        round_events: true,
        ..Default::default()
    };
    let raw = compute_classes(&input, &FlatIgp, &opts, None, false).unwrap();
    let classified = compute_with_workers(&input, &FlatIgp, &opts, None, true, || 1).unwrap();
    assert_eq!(classified, raw);
    assert_eq!(classified.groups.len(), 512);
    let shared = classified
        .routes
        .tables
        .iter()
        .filter(|t| !t.keys.is_empty())
        .count();
    assert!(shared > 0);
    assert!(shared < DOMAIN_VISITS / 2048, "{shared} shared groups");
    assert!(classified.routes.tables.last().unwrap().keys.is_empty());
    assert_eq!(
        install_candidates(&classified, &input.processes),
        install_candidates(&raw, &input.processes)
    );
    let held = BaseBgp {
        input: &input,
        igp: &FlatIgp,
        result: &classified,
    };
    for prior in [None, Some(&held)] {
        let parallel = compute_with_workers(&input, &FlatIgp, &opts, prior, true, || 4).unwrap();
        assert_eq!(parallel, raw);
    }
}

#[test]
fn classification_charges_the_signature_before_accepting_a_member() {
    let input = chain(&[("203.0.113.0/24", vec![])]);
    let net = Net::new(&input, &FlatIgp).unwrap();
    let groups = key_groups(&net);
    let list = PrefixList::new(vec![PrefixListEntry::new(
        1,
        true,
        "203.0.113.0/24".parse().unwrap(),
        None,
        None,
        None,
    )]);
    let classify = |b: &mut ClassBudget| pec_signature(&net, &groups[0], &[&list], 2, b).is_some();
    let mut measured = ClassBudget::default();
    assert!(classify(&mut measured));
    let visits = DOMAIN_VISITS - measured.visits;
    let bytes = DOMAIN_BYTES - measured.bytes;
    // One matcher and one line, one key, one network and one span slice.
    assert_eq!(visits, 2 + 1 + 1 + 1);
    assert_eq!(
        bytes,
        size_of::<PecSig>()
            + size_of::<(Family, Option<RouteDistinguisher>)>()
            + size_of::<bool>()
            + size_of::<PecNetwork>()
            + size_of::<&[SourceSpan]>()
    );
    for cap in [visits - 1, visits, visits + 1] {
        assert_eq!(
            classify(&mut ClassBudget { visits: cap, bytes }),
            cap >= visits
        );
    }
    for cap in [bytes - 1, bytes, bytes + 1] {
        assert_eq!(
            classify(&mut ClassBudget { visits, bytes: cap }),
            cap >= bytes
        );
    }
}
