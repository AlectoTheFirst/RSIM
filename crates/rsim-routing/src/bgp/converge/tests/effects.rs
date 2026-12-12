use super::*;

const PREFIX: &str = "203.0.113.0/24";

fn export_tie() -> BgpInput {
    let a = ip4(192, 0, 2, 1);
    let b = ip4(192, 0, 2, 2);
    let mut input = tie(&[(PREFIX, a)]);
    input.observed.clear();
    input.processes[0].neighbors.get_mut(&a).unwrap().subnet = crate::bgp::PeerSubnet::Unconnected;
    input.seeds[1].path.next_hop = Some(a);
    let mut receiver = BgpProcess::new(
        "r2",
        DEFAULT_VRF,
        Some(Platform::Iosxe),
        Asn(64500),
        v4(10, 255, 1, 1),
    );
    receiver.neighbors.insert(b, Neighbor::new(b, Asn(65000)));
    input.processes.push(receiver);
    let end = |device: &str, neighbor| SessionEnd {
        device: device.into(),
        vrf: DEFAULT_VRF.into(),
        neighbor,
    };
    input.sessions.push(Session {
        a: end("r1", a),
        b: end("r2", b),
    });
    input
}

#[test]
fn rejected_updates_still_distinguish_tied_exports() {
    let input = export_tie();
    let net = Net::new(&input, &FlatIgp).unwrap();
    let key = input.seeds[0].key;
    let g = Group::new(&net, &BTreeSet::from([key]));
    let sender = g.index[&(0, key)];
    let link = g.outlinks[sender][0];
    let choices = g.candidates(sender, &|_| Some(BestPath::None)).unwrap();
    let Choice::Tie(tied) = g.choose_unobserved(sender, &choices) else {
        panic!("both paths have the same next hop and rank");
    };
    let mut sent = BTreeSet::new();
    for (_, selection) in tied {
        let path = BestPath::Path((*selection.best).clone());
        assert_eq!(g.transfer(link, sender, &path), Offer::None);
        sent.insert(match g.sent(link, sender, &path) {
            Offer::None => None,
            Offer::Path(p) => Some(p.as_path.clone()),
            other => panic!("{other:?}"),
        });
    }
    assert_eq!(sent, [None, Some(AsPath::sequence(&[65000, 64500]))].into());
    let result = compute(&input, &FlatIgp).unwrap();
    assert_eq!(result.groups[0].outcome_count(), Some(2));
}

#[test]
fn export_denial_leaves_one_effect_even_with_distinct_provenance() {
    let mut input = export_tie();
    for (i, seed) in input.seeds.iter_mut().enumerate() {
        seed.path.spans = vec![SourceSpan::new("paths", i as u32, i as u32 + 1)];
    }
    let sender = &mut input.processes[0];
    sender.policy.policies.insert(
        "deny".into(),
        RoutePolicy {
            name: "deny".into(),
            body: PolicyBody::RouteMap(vec![Clause::new(10, false)]),
            spans: Vec::new(),
        },
    );
    sender
        .neighbors
        .get_mut(&ip4(192, 0, 2, 1))
        .unwrap()
        .export_policy = Some("deny".into());
    let result = ungrouped(&input, |g, picks, _| {
        let v = g.index[&(0, input.seeds[0].key)];
        assert_eq!(g.sent(g.outlinks[v][0], v, &picks[v]), Offer::None);
    });
    assert_eq!(result.groups[0].outcome_count(), Some(1));
}
