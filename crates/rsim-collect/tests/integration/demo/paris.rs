//! Parallel trunks on the Paris campus. Keep the missing-port experiment
//! in the parent module separate from these fully observed elections.
use super::*;
use rsim_core::{Mac, ReasonCode, SetArena};
use rsim_engine::BranchView;
use rsim_ingest::scenario::{Layer, SourcePatch};

const SHOP: &str = "10.11.10.11";
// Host octet, access switch and ingress port.
const HOSTS: [(u8, u8, u8); 3] = [(21, 1, 2), (32, 4, 1), (33, 4, 2)];

/// Observe a parallel trunk on VLAN 99. The older C1 sender ID 128.13 wins
/// that instance, so all learned destinations and the old root stay valid.
/// Leave the on-disk fixture and every VLAN 110 observation untouched.
fn observe_trunk(inputs: &mut [estate::Input]) {
    for (device, peer, local, far, role, mac) in [
        (
            "par-core1",
            "par-acc4",
            "1/0/14",
            "1/1/3",
            "Desg FWD",
            "025e.0022.00fe",
        ),
        (
            "par-acc4",
            "par-core1",
            "1/1/3",
            "1/0/14",
            "Altn BLK",
            "025e.0027.00fe",
        ),
    ] {
        let (config, file, sections) = inputs
            .iter_mut()
            .find_map(|input| match input {
                estate::Input::Iosxe {
                    name,
                    config,
                    file,
                    sections,
                    ..
                } if name == device => Some((config, file, sections)),
                _ => None,
            })
            .unwrap();
        let interface = format!("TenGigabitEthernet{local}");
        let number = local.rsplit('/').next().unwrap();
        let replace = |bytes: &mut Vec<u8>, before: &str, after: &str| {
            let text = std::str::from_utf8(bytes).unwrap();
            assert_eq!(text.matches(before).count(), 1, "{device} {before}");
            *bytes = text.replace(before, after).into_bytes();
        };
        *file = format!("{device}/parallel/config");
        replace(
            config,
            "\nend\n",
            &format!(
                "\ninterface {interface}\n description {peer}\n switchport trunk allowed vlan 99\n switchport mode trunk\n!\nend\n"
            ),
        );
        for section in ["interfaces", "acl_bindings", "lldp", "spanning_tree"] {
            sections.get_mut(section).unwrap().1 = format!("{device}/parallel/{section}");
        }
        let state = format!(
            "{interface} is up, line protocol is up (connected)\n  Hardware is Ten Gigabit Ethernet, address is {mac} (bia {mac})\n  Description: {peer}\n  MTU 1500 bytes, BW 10000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n  Full-duplex, 10Gb/s, media type is SFP+\n"
        );
        sections
            .get_mut("interfaces")
            .unwrap()
            .0
            .extend_from_slice(state.as_bytes());
        let acl = format!(
            "{interface} is up, line protocol is up\n  Internet protocol processing disabled\n"
        );
        sections
            .get_mut("acl_bindings")
            .unwrap()
            .0
            .extend_from_slice(acl.as_bytes());
        let discovery = &mut sections.get_mut("lldp").unwrap().0;
        let text = std::str::from_utf8(discovery).unwrap();
        let divider = "------------------------------------------------\n";
        let entries: Vec<_> = text.split(divider).skip(1).collect();
        let peer_info = entries
            .iter()
            .find(|row| row.contains(&format!("System Name: {peer}\n")))
            .unwrap();
        let chassis = peer_info.lines().nth(1).unwrap();
        let details = peer_info
            .split_once("Port Description: ")
            .unwrap()
            .1
            .split("Total entries displayed:")
            .next()
            .unwrap();
        let count = entries.len();
        let next = format!(
            "{divider}Local Intf: Te{local}\n{chassis}\nPort id: Te{far}\nPort Description: {details}\nTotal entries displayed: {}",
            count + 1
        );
        replace(
            discovery,
            &format!("Total entries displayed: {count}"),
            &next,
        );
        replace(
            &mut sections.get_mut("spanning_tree").unwrap().0,
            "\n\nVLAN0110",
            &format!("\nTe{local:<18}{role} 2000      128.{number:<4} P2p\n\nVLAN0110"),
        );
    }
}

#[derive(Clone, Copy, Debug)]
struct Election {
    cost: u32,
    sender: u16,
    cuts: &'static [u8],
    root: u8,
}

impl Election {
    fn layers(self) -> Vec<Layer> {
        let admit = |device: &str, port: &str, setting: String| {
            Layer::Source(SourcePatch::MergeSnippet {
                device: device.into(),
                section: "config".into(),
                text: format!(
                    "interface TenGigabitEthernet{port}\n switchport trunk allowed vlan 99,110\n spanning-tree vlan 110 {setting}\n"
                ),
            })
        };
        let mut layers = vec![
            admit(
                "par-core1",
                "1/0/14",
                format!("port-priority {}", self.sender),
            ),
            admit("par-acc4", "1/1/3", format!("cost {}", self.cost)),
        ];
        for port in self.cuts {
            layers
                .push(Layer::link_down(&format!("par-acc4:TenGigabitEthernet1/1/{port}")).unwrap());
        }
        layers
    }

    /// The sender on A4 can beat C2's path to C1 on this segment. At 1000
    /// C2 wins the designated comparison by bridge ID.
    fn designated_toward_c2(self) -> bool {
        self.root == 3 && !self.cuts.contains(&2) && self.cost < 1000
    }
}

fn first<'a>(branch: &'a BranchView<'_>, prefix: &str) -> &'a str {
    branch
        .steps
        .iter()
        .map(|s| s.function.as_str().split('/').next().unwrap())
        .find(|d| d.starts_with(prefix))
        .unwrap_or_else(|| {
            panic!(
                "no {prefix} on {:?}",
                branch
                    .steps
                    .iter()
                    .map(|s| s.function.as_str())
                    .collect::<Vec<_>>()
            )
        })
}

fn check_originals(answer: &Answer, header: &Header) {
    assert!(tuple(&answer.input, header));
    let arena = SetArena::standalone();
    let input = answer.input.copy_to(&arena).project_original();
    assert!(!input.is_empty());
    assert!(answer.branch_count() > 0);
    let per_run: Vec<_> = answer
        .runs
        .iter()
        .map(|run| {
            let original = run.input.project_original();
            assert_eq!(original.copy_to(&arena), input);
            original
        })
        .collect();
    for branch in answer.branches() {
        assert_eq!(branch.packets.project_original(), per_run[branch.run]);
        assert!(branch.packets.arena().fault().is_none());
    }
    assert!(arena.fault().is_none());
}

fn blocked(branch: &BranchView<'_>, device: &str, port: &str) {
    let end = branch.steps.last().unwrap();
    assert!(
        end.function
            .as_str()
            .starts_with(&format!("{device}/port/{port}/")),
        "{end:?}"
    );
    assert!(
        matches!(branch.verdict,Verdict::Drop(why) if why.code==ReasonCode::Denied
        && why.detail.contains(&format!("spanning tree blocks on {port} in VLAN 110 (alternate port, root 4206.025e00220000,"))),
        "{end:?}"
    );
}

fn open_edge(branch: &BranchView<'_>, device: &str, port: &str) {
    let end = branch.steps.last().unwrap();
    assert_eq!(end.function.as_str(), format!("{device}/port/{port}/out"));
    assert!(
        matches!(branch.verdict,Verdict::Unknown(why) if why.code==ReasonCode::NoLink
        && why.detail==format!("no known host or link on port {port}")),
        "{end:?}"
    );
}

/// A reply enters Paris through one core. The peer discards the flooded
/// frame at its routed handoff. Every other copy must terminate on its own
/// edge, on a blocked trunk, or at this sender.
fn check_return(reply: &Answer, sender: &EndpointId, host: (u8, u8, u8), case: Election) {
    let (octet, access, ingress) = host;
    let src = format!("10.22.110.{octet}");
    let response = Header::request(ip(SHOP), ip(&src), PROTO_TCP)
        .with_src_port(443)
        .with_dst_port(40000)
        .with_tcp_flags(18);
    check_originals(reply, &response);
    let mut outcomes = BTreeMap::new();
    let mut deliveries = Vec::new();
    for branch in reply.branches() {
        let end = branch.steps.last().unwrap();
        let mut fields = end.function.as_str().splitn(3, '/');
        let device = fields.next().unwrap();
        let stage = fields.next().unwrap();
        let tail = fields.next().unwrap();
        let port = if stage == "port" {
            tail.rsplit_once('/').unwrap().0
        } else {
            tail
        };
        let kind = match branch.verdict {
            Verdict::Deliver(endpoint) => {
                assert_eq!(stage, "port");
                assert_eq!(
                    end.function.as_str(),
                    format!("par-acc{access}/port/GigabitEthernet1/0/{ingress}/out")
                );
                assert_eq!(endpoint, &Destination::Endpoint(sender.clone()));
                assert_eq!(
                    reply.runs[branch.run].return_target(branch.end),
                    ReturnTarget::Sender
                );
                assert!(tuple(branch.packets, &response));
                let (root, core, number) = match (access, case.root) {
                    (1, _) => (1, 1, 10),
                    (4, 1) => (1, 1, 13),
                    (4, 2) => (2, 2, 13),
                    (4, 3) => (3, 1, 14),
                    _ => unreachable!(),
                };
                let peer = format!("par-core{core}/port/TenGigabitEthernet1/0/{number}/");
                let local = format!("par-acc{access}/port/TenGigabitEthernet1/1/{root}/");
                let mut steps = branch.steps.iter().map(|step| step.function.as_str());
                assert!(
                    steps.any(|step| step.starts_with(&peer))
                        && steps.any(|step| step.starts_with(&local)),
                    "{case:?} {src} return via {peer} to {local}"
                );

                assert_eq!(
                    branch.packets.single_dst_mac(),
                    Some(Mac([2, 94, 10, 22, 110, octet]))
                );
                deliveries.push((
                    first(&branch, "fra-dc-spine").to_owned(),
                    first(&branch, "par-core").to_owned(),
                ));
                "sender"
            }
            Verdict::Unknown(_) => {
                open_edge(&branch, device, port);
                "open"
            }
            Verdict::Drop(why) if stage == "handoff" => {
                assert_eq!(why.code, ReasonCode::Denied);
                assert_eq!(why.detail, "destination MAC not a MAC of the router");
                "handoff"
            }
            Verdict::Drop(_) => {
                blocked(&branch, device, port);
                if device == "par-acc4" {
                    let lost_by = match (case.cost, port) {
                        (2000, "TenGigabitEthernet1/1/1" | "TenGigabitEthernet1/1/3") => {
                            "sender port ID"
                        }
                        (3000, "TenGigabitEthernet1/1/2") => "sender bridge ID",
                        _ => "path cost",
                    };
                    assert!(
                        end.reason
                            .detail
                            .contains(&format!("lost root port election on {lost_by}")),
                        "{case:?} {:?}",
                        end.reason
                    );
                    if case.cost == 1000 && port == "TenGigabitEthernet1/1/2" {
                        assert!(
                            end.reason.detail.contains("designated by sender bridge ID"),
                            "{case:?} {:?}",
                            end.reason
                        );
                    }
                }
                "blocked"
            }
            other => panic!("{case:?} {src} {other:?}"),
        };
        *outcomes
            .entry((device.to_owned(), port.to_owned(), kind))
            .or_insert(0) += 1;
    }
    deliveries.sort();
    let paths = |spine, core| (format!("fra-dc-spine{spine}"), format!("par-core{core}"));
    assert_eq!(
        deliveries,
        [paths(1, 1), paths(1, 2), paths(2, 1), paths(2, 2)],
        "{case:?} {src}"
    );
    let mut expected = BTreeMap::new();
    let mut expect = |device: String, port: String, kind, n| {
        assert!(expected.insert((device, port, kind), n).is_none())
    };
    for core in [1, 2] {
        expect(format!("par-core{core}"), "Vlan110".into(), "handoff", 2);
    }
    for (n, ports) in [(1, 3), (2, 4), (3, 3), (4, 3)] {
        let device = format!("par-acc{n}");
        if n == access {
            expect(
                device.clone(),
                format!("GigabitEthernet1/0/{ingress}"),
                "sender",
                4,
            );
        } else {
            for p in 1..=ports {
                expect(device.clone(), format!("GigabitEthernet1/0/{p}"), "open", 4);
            }
        }
        if n != 4 {
            expect(device, "TenGigabitEthernet1/1/2".into(), "blocked", 4);
        }
    }
    for p in 1..=3 {
        if p == case.root || case.cuts.contains(&p) {
            continue;
        }
        if p == 2 && case.designated_toward_c2() {
            if access != 4 {
                expect(
                    "par-core2".into(),
                    "TenGigabitEthernet1/0/13".into(),
                    "blocked",
                    4,
                );
            }
        } else {
            expect(
                "par-acc4".into(),
                format!("TenGigabitEthernet1/1/{p}"),
                "blocked",
                4,
            );
        }
    }
    assert_eq!(outcomes, expected, "{case:?} {src}");
}

/// On the way to C1 through C2, a missing dynamic row for the virtual
/// MAC causes a second flood. Only Po1 can reach the active gateway.
fn via_standby(branch: &BranchView<'_>, ends: &mut Vec<String>) -> bool {
    let second = branch
        .steps
        .iter()
        .filter_map(|s| s.flood_copy.as_ref())
        .nth(1)
        .expect("C2 issues a copy");
    assert_eq!(second.flood.as_str(), "par-core2/flood");
    assert_eq!(second.count, 5);
    assert!(second.index < second.count);
    let name = second.port.as_str();
    if name == "Port-channel1" {
        assert!(branch.steps.iter().any(|s| {
            s.function
                .as_str()
                .starts_with("par-core1/port/Port-channel1/")
        }));
        return true;
    }
    ends.push(name.to_owned());
    if name == "svi/Vlan110" {
        assert_eq!(
            branch.steps.last().unwrap().function.as_str(),
            "par-core2/handoff/Vlan110"
        );
        assert!(
            matches!(branch.verdict,Verdict::Drop(why) if why.code==ReasonCode::Denied && why.detail=="destination MAC not a MAC of the router")
        );
    } else {
        let n = match name {
            "TenGigabitEthernet1/0/10" => 1,
            "TenGigabitEthernet1/0/11" => 2,
            "TenGigabitEthernet1/0/12" => 3,
            _ => panic!("{second:?}"),
        };
        blocked(branch, &format!("par-acc{n}"), "TenGigabitEthernet1/1/2");
    }
    false
}

fn check_path(t: &Twin, host: (u8, u8, u8), case: Election) {
    let (octet, access, ingress) = host;
    let src = format!("10.22.110.{octet}");
    let device = format!("par-acc{access}");
    let sender = owner(t, &src);
    let recipient = owner(t, SHOP);
    let request = Header::request(ip(&src), ip(SHOP), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    let answer = run(t, &src, SHOP, PROTO_TCP, 443);
    check_originals(&answer, &request);
    delta::assert_reply_coverage(&answer);
    let root = if access == 1 { 1 } else { case.root };
    let cost = match root {
        1 => 2000,
        2 => 3000,
        3 => case.cost,
        _ => unreachable!(),
    };
    let extra = access == 4 && case.designated_toward_c2();
    let flood = format!("{device}/flood");
    let uplink = format!("TenGigabitEthernet1/1/{root}");
    let mut issued = BTreeMap::new();
    let mut ports: Vec<_> = (1..=3)
        .filter(|n| *n != ingress)
        .map(|p| format!("GigabitEthernet1/0/{p}"))
        .collect();
    ports.push(uplink.clone());
    if extra {
        ports.push("TenGigabitEthernet1/1/2".into());
    }
    ports.sort();
    // Count each outgoing edge once, then check every resulting branch.
    answer.visit_steps(|s| {
        if let Some(copy) = &s.flood_copy
            && copy.flood.as_str() == flood
        {
            assert_eq!(copy.count as usize, ports.len(), "{case:?} {src} {copy:?}");
            assert!(copy.index < copy.count);
            assert!(issued.insert(copy.index, copy.port.to_string()).is_none());
        }
    });
    let mut sent: Vec<_> = issued.values().cloned().collect();
    sent.sort();
    assert_eq!(sent, ports, "{case:?} {src}");
    let mut deliveries = Vec::new();
    let mut local_ends = Vec::new();
    let mut standby_ends = Vec::new();
    let mut seen_replies = std::collections::BTreeSet::new();
    for branch in answer.branches() {
        let copy = branch
            .steps
            .iter()
            .find_map(|s| s.flood_copy.as_ref())
            .unwrap();
        assert_eq!(copy.flood.as_str(), flood);
        assert_eq!(issued[&copy.index], copy.port.as_str());
        let reply = answer.reply_for(&branch);
        let port = copy.port.as_str();
        if port.starts_with("GigabitEthernet") {
            open_edge(&branch, &device, port);
            assert!(reply.is_none());
            local_ends.push(port.to_owned());
            continue;
        }
        let (core, number) = match (access, port) {
            (1, "TenGigabitEthernet1/1/1") => (1, 10),
            (4, "TenGigabitEthernet1/1/1") => (1, 13),
            (4, "TenGigabitEthernet1/1/2") => (2, 13),
            (4, "TenGigabitEthernet1/1/3") => (1, 14),
            _ => panic!("{src} {copy:?}"),
        };
        let far = format!("par-core{core}/port/TenGigabitEthernet1/0/{number}/");
        assert!(
            branch
                .steps
                .iter()
                .any(|s| s.function.as_str().starts_with(&far)),
            "{case:?} {src} {far} {:?}",
            branch.verdict
        );
        if port != uplink {
            assert!(extra);
            assert!(branch.steps.iter().any(|s|s.reason.detail.contains("spanning tree forwards on TenGigabitEthernet1/1/2 in VLAN 110 (designated port, root 4206.025e00220000, cost 999,")));
            blocked(&branch, "par-core2", "TenGigabitEthernet1/0/13");
            assert!(reply.is_none());
            local_ends.push(port.to_owned());
            continue;
        }
        let root_reason = format!(
            "spanning tree forwards on {uplink} in VLAN 110 (root port, root 4206.025e00220000, cost {cost},"
        );
        assert!(
            branch
                .steps
                .iter()
                .any(|s| s.function.as_str().starts_with(&format!("{device}/"))
                    && s.reason.detail.contains(&root_reason)),
            "{case:?} {src} {:?}",
            branch
                .steps
                .iter()
                .map(|s| &s.reason.detail)
                .collect::<Vec<_>>()
        );
        if root == 2 && !via_standby(&branch, &mut standby_ends) {
            assert!(reply.is_none());
            continue;
        }
        assert_eq!(
            branch.verdict,
            &Verdict::Deliver(Destination::Endpoint(recipient.clone())),
            "{case:?} {src}"
        );
        for name in ["par-core1", "par-wan1", "fra-wan1", "fra-dc-bl1"] {
            assert_eq!(first(&branch, name), name);
        }
        deliveries.push((
            first(&branch, "fra-dc-spine").to_owned(),
            first(&branch, "fra-dc-leaf").to_owned(),
        ));
        assert!(tuple(branch.packets, &request));
        assert_eq!(
            branch.packets.single_dst_mac(),
            Some(Mac([2, 94, 10, 11, 10, 11]))
        );
        let Some(ReplyResult::Ran(back)) = reply else {
            panic!("{case:?} no reply for {src}")
        };
        // A shared reply still needs a valid association on every branch.
        if seen_replies.insert(std::sync::Arc::as_ptr(back)) {
            check_return(back, &sender, host, case);
        }
    }
    if root == 2 {
        standby_ends.sort();
        assert_eq!(
            standby_ends,
            [
                "TenGigabitEthernet1/0/10",
                "TenGigabitEthernet1/0/11",
                "TenGigabitEthernet1/0/12",
                "svi/Vlan110"
            ],
            "{case:?} {src}"
        );
    }
    local_ends.sort();
    ports.retain(|p| p != &uplink);
    assert_eq!(local_ends, ports, "{case:?} {src}");
    deliveries.sort();
    let paths = |spine, leaf| (format!("fra-dc-spine{spine}"), format!("fra-dc-leaf{leaf}"));
    assert_eq!(
        deliveries,
        [paths(1, 1), paths(1, 2), paths(2, 1), paths(2, 2)],
        "{case:?} {src}"
    );
}

#[tokio::test]
#[ignore = "slow-e2e"]
async fn admitting_vlan_110_on_an_observed_parallel_trunk_preserves_each_return() {
    let tmp = tempfile::tempdir().unwrap();
    let cycles = rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    assert_eq!(cycles.len(), 3);
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().unwrap();
    let (mut inputs, skipped) = estate::inputs(&store, &snap).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let sessions = estate::session_inputs(&store, &snap).unwrap();
    observe_trunk(&mut inputs);
    let before = estate::assemble_with(inputs.clone(), &sessions);
    let near = ("par-acc4".into(), "TenGigabitEthernet1/1/3".into());
    let far = ("par-core1".into(), "TenGigabitEthernet1/0/14".into());
    assert_eq!(before.links[&near].as_slice(), std::slice::from_ref(&far));
    assert_eq!(before.links[&far], [near]);
    let initial = before.builder.build().unwrap();
    let base = estate::assemble_base(inputs.clone(), &sessions, &initial).unwrap();
    for (octet, _, _) in HOSTS {
        let src = format!("10.22.110.{octet}");
        expect(
            &initial,
            (&src, SHOP, PROTO_TCP, 443),
            VerdictKind::Deliver,
            "fra-dc-leaf1/vlan10/",
        );
    }

    // Only the two snippets change. In particular neither the gateway
    // ownership nor the link costs elsewhere depend on the chosen sender.
    let mut cases = Vec::new();
    for cuts in [&[][..], &[2][..]] {
        for (cost, sender, root) in [
            (1999, 144, 3),
            (2001, 112, 1),
            (2000, 112, 3),
            (2000, 144, 1),
        ] {
            cases.push(Election {
                cost,
                sender,
                cuts,
                root,
            });
        }
    }
    for (cost, cuts, root) in [
        (999, &[][..], 3),
        (1000, &[], 3),
        (2999, &[1], 3),
        (3000, &[1], 3),
        (3001, &[1], 2),
        (1999, &[3], 1),
        (1999, &[1, 2], 3),
        (1999, &[1, 3], 2),
        (1999, &[2, 3], 1),
    ] {
        cases.push(Election {
            cost,
            sender: 128,
            cuts,
            root,
        });
    }
    for case in cases {
        let layers = case.layers();
        let after = estate::assemble_scenario_on(
            &base,
            &initial,
            inputs.clone(),
            &sessions,
            &BTreeMap::new(),
            &layers,
        )
        .unwrap();
        assert!(
            after.spanning_tree.calculated > 0,
            "{case:?} {:?}",
            after.spanning_tree
        );
        assert_eq!(
            after.spanning_tree.unresolved, 0,
            "{case:?} {:?}",
            after.spanning_tree
        );
        let t = after.builder.build().unwrap();
        for host in HOSTS {
            check_path(&t, host, case);
        }
    }
}
