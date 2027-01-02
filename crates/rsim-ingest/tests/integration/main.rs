/// Verify the builder left no avoidable retained storage, using the
/// allocation sizes of an independently compacted copy as the bound.
fn compact_routes(fib: &rsim_functions::Fib) {
    let mut copy = fib.clone();
    if let Some((prefix, original)) = fib.entries().into_iter().next() {
        let guard = fib.guard(&prefix);
        for n in 0..64 {
            let mut changed = original.clone();
            changed.spans = vec![rsim_core::SourceSpan::line(format!("change-{n}"), 1)];
            copy.insert(prefix, changed);
        }
        copy.insert(prefix, original);
        if let Some(g) = guard {
            copy.set_guard(&prefix, g);
        }
    }
    let pressure = copy.storage_bytes();
    copy.shrink_to_fit();
    assert!(fib.same_routes(&copy));
    for ((used, retained), ((before, allocated), (live, bound))) in fib
        .storage_bytes()
        .into_iter()
        .zip(pressure.into_iter().zip(copy.storage_bytes()))
    {
        assert_eq!(used, live);
        assert!(
            retained <= bound,
            "retained {retained} bytes vs compact {bound}"
        );
        assert!(live <= before && bound <= allocated);
    }
}

/// A summary is a partition of the original request, even with ECMP.
fn assert_partition(a: &rsim_engine::Answer, input: &rsim_core::PacketSet) {
    let mut seen = input.empty();
    for part in &a.summary {
        assert!(!part.packets.is_empty());
        let packets = part.packets.copy_to(input.arena());
        assert!(seen.intersect(&packets).is_empty());
        seen = seen.union(&packets);
    }
    assert_eq!(&seen, input);
}

/// Spot-check the actual bindings of the representative packet path.
fn binding_spans(t: &rsim_engine::Twin, expected: &[(&str, &str, u32, u32)]) {
    assert!(!expected.is_empty());
    for &(id, file, first, last) in expected {
        let f = t
            .function(&rsim_core::FunctionId::new(id))
            .unwrap_or_else(|| panic!("missing {id}"));
        let span = rsim_core::SourceSpan::new(file, first, last);
        assert!(
            f.provenance().contains(&span),
            "{id} missing {span:?} in {:?}",
            f.provenance()
        );
    }
}

/// A peer can prune its FDB before the failed port appears on its path.
/// Probe the actual port as well to verify the scenario evidence.
fn assert_down_gate(t: &rsim_engine::Twin, id: &str, action: &str) {
    use rsim_core::{Context, FlowState, Header, Outcome, PROTO_TCP, PacketSet};
    let frame = Header::request(
        "192.0.2.10".parse().unwrap(),
        "192.0.2.20".parse().unwrap(),
        PROTO_TCP,
    )
    .untagged();
    let packets = PacketSet::single(&t.arena(None), &frame);
    let out =
        t.function(&id.into())
            .unwrap()
            .apply(&packets, &Context::default(), &FlowState::new());
    rsim_engine::check_partition(&packets, &out).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].outcome,
        Outcome::Drop,
        "{action} {id} {:?}",
        out[0].reason
    );
    let f = t.function(&id.into()).unwrap();
    assert!(
        f.provenance()
            .iter()
            .chain(&out[0].spans)
            .any(|s| s.file.as_ref() == format!("layer 1: {action}")),
        "{id} {:?}",
        f.provenance()
    );
}

fn no_rib(input: rsim_ingest::estate::Input, port: &str) {
    use rsim_core::{Header, PROTO_TCP, ReasonCode, Verdict};
    use rsim_engine::{Executor, Query};
    let t = rsim_ingest::estate::assemble(vec![input])
        .builder
        .build()
        .unwrap();
    for dst in ["192.0.2.1", "203.0.113.1"] {
        let h = Header::request(
            "192.0.2.2".parse().unwrap(),
            dst.parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
        let a = Executor::new(&t)
            .run(&Query::path(&t, &h).with_ingress("r1", port).without_reply())
            .unwrap();
        assert_eq!(a.branch_count(), 1);
        let b = a.branches().next().unwrap();
        if dst == "192.0.2.1" {
            assert!(matches!(b.verdict, Verdict::Deliver(_)), "{:?}", b.verdict);
        } else {
            assert!(
                matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::NotCollected&&r.detail.contains("VRF default")),
                "{:?}",
                b.verdict
            );
            assert_eq!(b.steps.last().unwrap().function.as_str(), "r1/route");
        }
    }
}

mod bgp;
mod bgp_as_sets;
mod bgp_capabilities;
mod bgp_ecmp;
mod bgp_expiry;
mod bgp_ipv6;
mod bgp_nht;
mod bgp_peer_contract;
mod bgp_peers;
mod bgp_policy_boundaries;
mod bgp_resolution;
mod bgp_routes;
mod bgp_routing;
mod bgp_truncation;
mod bgp_xr_prepend;
mod cable_guard;
mod equinix;
mod equinix_edge;
mod equinix_estate;
mod estate;
mod facts;
mod igp_tables;
mod infrahub;
mod iosxe;
mod iosxe_l3;
mod iosxe_links;
mod iosxr;
mod iosxr_endpoints;
mod iosxr_l3;
mod iosxr_links;
mod iosxr_ospf_config;
mod links;
mod nxos;

/// Check every original request and its translated five-tuple together.
fn assert_tcp_translation(
    answer: &rsim_engine::Answer,
    step: &str,
    original: rsim_core::Header,
    current: rsim_core::Header,
) {
    use rsim_core::{HeaderField::*, PacketSet};
    let fields = [SrcIp, SrcPort, DstIp, DstPort, Protocol];
    let branches = answer.branches().collect::<Vec<_>>();
    let [branch] = branches.as_slice() else {
        panic!("expected one branch at {step}")
    };
    let mut translations = branch.steps.iter().filter(|s| s.function.as_str() == step);
    let output = &translations
        .next()
        .unwrap_or_else(|| panic!("missing {step}"))
        .output;
    assert!(translations.next().is_none(), "repeated {step}");
    let expected = PacketSet::single(output.arena(), &original)
        .project_with_original(&[])
        .intersect(&PacketSet::single(output.arena(), &current).project(&fields));
    assert!(!expected.is_empty());
    assert_eq!(
        output.project_with_original(&fields),
        expected,
        "{step} {:?}",
        output.witness()
    );
}

mod nxos_irb;
mod nxos_mcast;
mod nxos_vpc;
mod nxos_vpc_vtep;
mod nxos_vxlan;
mod nxos_vxlan_scenario;
mod ospf;
mod pve;
mod pve_estate;
mod scenario;
mod spanning_tree;
mod velocloud;
mod velocloud_lower;
mod vyos;

#[path = "../../../../tests/cases.rs"]
mod cases;
