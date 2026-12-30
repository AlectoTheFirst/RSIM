//! Wired and wireless access paths to a router with two ways out of one WAN.

use rsim_cli::{args, commands, json, text};
use rsim_contract::args::Form;
use rsim_contract::twin::TwinJson;
use rsim_core::{AddrField, Mac, Prefix, PrefixTable, TriePrefixTable};
use rsim_engine::{AttachmentKind, AttachmentRecord, EdgeInterface, Twin, TwinBuilder};
use rsim_functions::{
    HostMac, HostResolution, Layer3HandOff, Meta, PortIngress, TagRules, WirelessAttachment,
};
use rsim_ingest::collected::{AddressRow, Collected, RouteRow, row_span};
use rsim_ingest::{read_json, vyos};
use serde_json::{Value, json};

const LAN: &str = "192.0.2.0/24";
const GATEWAY: Mac = Mac([0, 0, 94, 0, 83, 1]);

/// The UI and terminal use these same public fields in their trace tests.
#[test]
fn routing_causes_survive_forwarding_and_json() {
    use rsim_cli::json::{FromEngine, ReasonJson, SpanJson};
    use rsim_core::{
        Attr, Context, FlowState, NetFunction, Outcome, PacketSet, ReasonCode, SetArena, SetSpec,
        SourceSpan,
    };
    use rsim_functions::{Fib, Route, RouteKind, RouteLookup, RouteProtocol};
    let packets = PacketSet::from_spec(
        &SetArena::standalone(),
        &SetSpec {
            dst_ip: Some(vec!["10.4.0.10/32".parse().unwrap()]),
            ..Default::default()
        },
    );
    let ctx = Context {
        vrf: Attr::Known("default".into()),
        ..Default::default()
    };
    let source = SourceSpan::line("spine1.conf", 10);
    let mut cases = Vec::new();
    for (code, cause, spans) in [
        (
            ReasonCode::RoutingBudget,
            "BGP resource limit: prefix group admission, spine1 default 10.4.0.0/24",
            vec![source.clone()],
        ),
        (
            ReasonCode::RoutingInternal,
            "internal error: no stable outcome at the fixed point of the forward pass, spine1 default 10.4.0.0/24",
            vec![source],
        ),
        (
            ReasonCode::IncompleteTable,
            "alternatives not collected: neighbor 192.0.2.1 at spine1 default for 10.4.0.0/24",
            vec![],
        ),
        (
            ReasonCode::IncompleteTable,
            "no convergence: a cycle of 3 rounds from round 1",
            vec![],
        ),
    ] {
        let mut fib = Fib::new();
        fib.insert(
            "10.4.0.0/24".parse().unwrap(),
            Route::unknown_with(RouteKind::Learned(RouteProtocol::Bgp), code, cause, spans),
        );
        let lookup = RouteLookup {
            meta: Meta {
                id: "spine1/route".into(),
                device: "spine1".into(),
                profile: "test".into(),
                processing_delay_ns: None,
                provenance: vec![],
            },
            tables: [("default".into(), fib)].into(),
            fallback: None,
            local: None,
        };
        let branches = lookup.apply(&packets, &ctx, &FlowState::default());
        assert_eq!(branches.len(), 1);
        let b = &branches[0];
        assert_eq!(b.outcome, Outcome::Unknown);
        assert_eq!(b.packets, packets);
        cases.push(json!({
            "reason": ReasonJson::new(&b.reason),
            "provenance": b.spans.iter().map(SpanJson::new).collect::<Vec<_>>(),
        }));
    }
    let expected: Vec<Value> = serde_json::from_str(include_str!("routing_reasons.json")).unwrap();
    assert_eq!(cases, expected);
}

fn access(b: &mut TwinBuilder, blocked: bool) {
    let profile = vyos::profile();
    b.add(Layer3HandOff {
        meta: Meta::new("r1/handoff/eth0", "r1", &profile),
        macs: [GATEWAY].into(),
        untagged: Some("r1/in/eth0.10".into()),
        tagged: Default::default(),
        stacked: Default::default(),
        tags: TagRules::not_known(&[0x8100], None),
        unknown_mac_reason: None,
        compiled: Default::default(),
    });
    for host in 10..30 {
        let wired = host % 2 == 0;
        let device = if wired { "sw1" } else { "ap1" };
        let port = if wired {
            format!("port/{host}")
        } else {
            format!("wlan/{host}")
        };
        let address = [192, 0, 2, host].into();
        let mut hosts = TriePrefixTable::new();
        hosts.insert(
            Prefix::host(address),
            HostMac {
                mac: Mac([0, 0, 94, 0, 83, host]),
                spans: vec![],
            },
        );
        b.attachment(AttachmentRecord {
            address,
            device: device.into(),
            interface: port.clone().into(),
            kind: AttachmentKind::Client,
            host: format!("client-{host}"),
            provenance: vec![],
        });
        b.add(HostResolution {
            meta: Meta::new(format!("{device}/host/{port}"), device, &profile),
            interface: port.clone().into(),
            hosts,
            local: vec![LAN.parse().unwrap()],
            gateway: vec![HostMac {
                mac: GATEWAY,
                spans: vec![],
            }],
            next: format!("{device}/{port}/in").into(),
        });
        let meta = Meta::new(format!("{device}/{port}/in"), device, &profile);
        if wired {
            b.add(PortIngress {
                meta,
                port: port.into(),
                native: (!(blocked && host == 10)).then(|| "lan".into()),
                tagged: Default::default(),
                tags: TagRules::not_known(&[0x8100], Some(10)),
                next: "r1/handoff/eth0".into(),
            });
        } else {
            b.add(WirelessAttachment {
                meta,
                port: port.into(),
                bridge_domain: "lan".into(),
                next: "r1/handoff/eth0".into(),
            });
        }
    }
}

fn twin(second: &str, blocked: bool, special_nat: bool) -> Twin {
    let mut config: Value = serde_json::from_slice(include_bytes!(
        "../../../rsim-ingest/tests/fixtures/vyos/r1-config.json"
    ))
    .unwrap();
    config["firewall"]["group"]["address-group"]["vpn-clients"]["address"] =
        json!(["192.0.2.43/32", second]);
    if special_nat {
        config["nat"]["source"]["rule"]["50"] = json!({
            "outbound-interface": {"name": "pppoe0"},
            "source": {"address": "192.0.2.11"},
            "translation": {"address": "203.0.113.11"}
        });
    }
    let doc = read_json(&serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let collected = Collected {
        addresses: vec![AddressRow {
            interface: "pppoe0".into(),
            prefix: "203.0.113.10/32".into(),
            span: row_span("r1", "addresses", "b2", 0),
        }],
        routes: vec![RouteRow {
            vrf: "default".into(),
            prefix: "0.0.0.0/0".into(),
            protocol: "kernel".into(),
            selected: true,
            next_hop: None,
            interface: Some("pppoe0".into()),
            kind: None,
            active: None,
            span: row_span("r1", "routes", "b1", 0),
            distance: None,
            metric: None,
        }],
        ..Default::default()
    };
    let low = vyos::lower(
        "r1",
        "r1/config".into(),
        &vyos::profile(),
        &vyos::read(&doc),
        &collected,
        &Default::default(),
        &Default::default(),
        true,
    );
    let mut b = TwinBuilder::new();
    for f in low.functions {
        b.add_arc(f);
    }
    b.edge_interface(EdgeInterface {
        device: "r1".into(),
        interface: "eth0.10".into(),
        networks: vec![LAN.parse().unwrap()],
        provenance: vec![],
    });
    access(&mut b, blocked);
    b.build().unwrap()
}

fn query() -> rsim_cli::SetInput {
    args::set_query(
        json!({
            "topology": "access",
            "source.ip": LAN,
            "destination.ip": "203.0.113.53",
            "network.transport": "tcp",
            "destination.port": 53
        })
        .as_object()
        .unwrap(),
        &[],
    )
    .unwrap()
}

#[test]
fn one_exit_has_direct_and_wireguard_groups_across_access_paths() {
    let input = query();
    for (second, last, blocked) in [("192.0.2.44/31", 45, false), ("192.0.2.44/32", 44, true)] {
        let t = twin(second, blocked, false);
        let a = commands::run_set(&input, &t).unwrap();
        let full = json::SetAnswerOut {
            rsim_json: json::VERSION,
            kind: "set_answer".into(),
            topology: "access".into(),
            twin: TwinJson::builtin("access").unwrap(),
            query: input.echo(),
            answer: json::try_answer_json(&a).unwrap(),
        };
        let answer = &full.answer;
        assert_eq!(answer.branches.len(), 22);
        assert!(answer.replies.is_empty());
        assert_eq!(answer.summary.len(), 1 + usize::from(blocked));
        let groups = &answer.forwarding_groups;
        assert_eq!(groups.len(), 2 + usize::from(blocked));
        let via = groups.iter().find(|g| !g.tunnels.is_empty()).unwrap();
        assert_eq!(via.tunnels, ["r1/wireguard/wg0"]);
        assert_eq!(via.branches.len(), 1);
        let direct = groups.iter().find(|g| g.branches.len() > 1).unwrap();
        assert!(direct.tunnels.is_empty());
        assert_eq!(direct.branches.len(), 21 - usize::from(blocked));
        let mut indexes: Vec<_> = groups.iter().flat_map(|g| &g.branches).copied().collect();
        indexes.sort_unstable();
        assert_eq!(indexes, (0..22).collect::<Vec<_>>());

        let host = |n| {
            a.input
                .in_prefix(AddrField::Src, &Prefix::host([192, 0, 2, n].into()))
        };
        let tunnel = (43..=last).map(host).reduce(|x, y| x.union(&y)).unwrap();
        let mut rest = a.input.difference(&tunnel);
        if blocked {
            let drop = groups
                .iter()
                .find(|g| answer.branches[g.branches[0]].verdict.kind == "drop")
                .unwrap();
            assert_eq!(
                json!(drop.packets),
                json!(json::packet_json(&host(10)).unwrap())
            );
            rest = rest.difference(&host(10));
        }
        assert_eq!(
            json!(via.packets),
            json!(json::packet_json(&tunnel).unwrap())
        );
        assert_eq!(
            json!(direct.packets),
            json!(json::packet_json(&rest).unwrap())
        );
        for index in direct.branches.iter().chain(&via.branches) {
            let branch = &answer.branches[*index];
            assert_eq!(branch.verdict.kind, "exit");
            assert!(branch.steps.iter().any(|s| s.function == "r1/snat"));
            assert_eq!(branch.steps.last().unwrap().function, "r1/out/pppoe0");
            assert_eq!(
                branch
                    .steps
                    .iter()
                    .any(|s| s.function == "r1/wireguard/wg0"),
                via.branches.contains(index)
            );
        }
        for start in ["sw1/host/", "ap1/host/", "r1/in/eth0.10"] {
            assert!(
                direct
                    .branches
                    .iter()
                    .any(|i| { answer.branches[*i].steps[0].function.starts_with(start) })
            );
        }
        let rendered = text::set(&full);
        assert!(rendered.contains("via r1/wireguard/wg0, branches"));
        for form in [Form::Summary, Form::Steps] {
            let brief = json::try_brief_json(&a, form).unwrap();
            let from_full = json::SetBriefOut::from_full(&full, form);
            assert_eq!(json!(brief.forwarding_groups), json!(groups));
            assert_eq!(json!(from_full.answer.forwarding_groups), json!(groups));
        }
    }
}

#[test]
fn a_distinct_source_translation_keeps_its_own_exit_group() {
    let t = twin("192.0.2.44/32", false, true);
    let a = commands::run_set(&query(), &t).unwrap();
    let answer = json::try_brief_json(&a, Form::Summary).unwrap();
    assert_eq!(answer.summary.len(), 1);
    assert_eq!(answer.forwarding_groups.len(), 3);
    let translated = answer
        .forwarding_groups
        .iter()
        .find(|g| g.branches.len() == 1 && g.tunnels.is_empty())
        .unwrap();
    let branch = a.branches().nth(translated.branches[0]).unwrap();
    assert_eq!(
        branch.packets.single_original_address(AddrField::Src),
        Some([192, 0, 2, 11].into())
    );
    assert_eq!(
        branch.packets.single_address(AddrField::Src),
        Some([203, 0, 113, 11].into())
    );
}
