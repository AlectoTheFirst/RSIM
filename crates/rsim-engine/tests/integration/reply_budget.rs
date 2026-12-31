//! Keep the topology fixed across the reply work limit. Every address
//! is an observed host, including the first and last address in the /23.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use rsim_core::{AddrField, Destination, NeighbourTarget, PacketSet, SetSpec, Unstated, Verdict};
use rsim_engine::{
    Answer, ExecOptions, Executor, Query, ReplyResult, ReturnTarget, Twin, TwinBuilder,
};
use rsim_functions::{EgressMode, Neighbour, RouteKind};
use rsim_topologies::{Dev, add_host, endpoint, generic_router};

fn destination(i: usize) -> IpAddr {
    Ipv4Addr::from(0xc612_0000u32 + i as u32).into()
}

fn hosts() -> Twin {
    let edge = Dev::new("border", generic_router());
    let mut t = TwinBuilder::new();
    let ports = ["clients", "servers"];
    for port in ports {
        t.add(edge.ingress(port, "vrf", 1));
        t.add(edge.egress(port, EgressMode::Routed, None, 6));
    }
    t.add(edge.vrf(&[], "route", 2));
    t.add(edge.routes(
        "default",
        &[
            (
                "192.0.2.0/24",
                RouteKind::Connected,
                &[("clients", None, "nexthop")],
            ),
            (
                "198.18.0.0/23",
                RouteKind::Connected,
                &[("servers", None, "nexthop")],
            ),
        ],
        3,
    ));
    let mut resolve = edge.nexthop(&[], &ports, 5);
    for i in 0..=512 {
        let (port, name, addr) = if i == 512 {
            (
                "clients",
                "sender".to_owned(),
                "192.0.2.10".parse().unwrap(),
            )
        } else {
            ("servers", format!("service-{i}"), destination(i))
        };
        add_host(
            &mut t,
            endpoint(&name, &addr.to_string(), edge.id(&format!("in/{port}"))),
        );
        let line = 10 + i as u32;
        resolve.neighbours.push(
            addr,
            Neighbour {
                interface: port.into(),
                target: NeighbourTarget::Endpoint(name.as_str().into()),
                owner: name,
                mac: None,
                spans: vec![edge.span(line, line)],
                assumption: None,
            },
        );
    }
    t.add(resolve);
    t.build().unwrap()
}

fn request(t: &Twin, bits: u8) -> Query {
    let spec = SetSpec {
        src_ip: Some(vec!["192.0.2.10/32".parse().unwrap()]),
        dst_ip: Some(vec![format!("198.18.0.0/{bits}").parse().unwrap()]),
        protocol: Some(vec![(6, 6)]),
        src_port: Some(vec![(40000, 40000)]),
        dst_port: Some(vec![(443, 443)]),
        ..Default::default()
    };
    Query::set(PacketSet::from_query_spec(
        &t.arena(None),
        &spec,
        Unstated::Defaults,
    ))
}

fn belongs_to_sender(answer: &Answer, n: usize, limit: usize) -> bool {
    let mut seen = BTreeSet::new();
    let replies = answer.reply_index();
    let mut complete = 0;
    for b in answer.branches() {
        let Some(IpAddr::V4(ip)) = b.packets.single_original_address(AddrField::Dst) else {
            return false;
        };
        let Some(i) = u32::from(ip).checked_sub(0xc612_0000) else {
            return false;
        };
        if i as usize >= n
            || !seen.insert(ip)
            || !matches!(b.verdict, Verdict::Deliver(Destination::Endpoint(owner)) if owner.as_str() == format!("service-{i}"))
        {
            return false;
        }
        match replies.get(&b) {
            Some(ReplyResult::Ran(back)) if b.index < limit => {
                let mut paths = back.branches();
                let Some(path) = paths.next() else {
                    return false;
                };
                if paths.next().is_some()
                    || path.packets.single_address(AddrField::Src) != Some(ip.into())
                    || path.packets.single_address(AddrField::Dst)
                        != Some("192.0.2.10".parse().unwrap())
                    || !matches!(path.verdict, Verdict::Deliver(Destination::Endpoint(owner)) if owner.as_str() == "sender")
                    || back.runs[path.run].return_target(path.end) != ReturnTarget::Sender
                {
                    return false;
                }
                complete += 1;
            }
            Some(ReplyResult::NotRun(why))
                if b.index >= limit && why == &format!("reply run limit {limit} reached") => {}
            _ => return false,
        }
    }
    seen.len() == n && complete == n.min(limit)
}

#[test]
fn every_destination_keeps_its_own_reply_or_an_explicit_refusal() {
    let twin = hosts();
    assert_eq!(twin.endpoints().count(), 513);
    let default = ExecOptions::default();
    assert_eq!(default.max_runs, 256);
    for (bits, limit) in [
        (32, 256),
        (30, 256),
        (28, 256),
        (26, 256),
        (25, 256),
        (24, 256),
        (23, 256),
        (23, 512),
    ] {
        let n = 1usize << (32 - bits);
        let options = ExecOptions {
            max_runs: limit,
            ..default
        };
        let (mut answer, stats) = Executor::with_options(&twin, options)
            .run_with_stats(&request(&twin, bits))
            .unwrap();
        assert_eq!(stats.attempts, n);
        assert_eq!(stats.preparations, n.min(limit));
        assert_eq!(stats.completed, n.min(limit));
        assert_eq!(stats.refused, n.saturating_sub(limit));
        assert_eq!(stats.failed, 0);
        assert_eq!(stats.cache_hits, 0);
        assert_eq!(answer.summary.len(), n);
        assert_eq!(answer.replies.len(), n);
        assert!(belongs_to_sender(&answer, n, limit));
        answer.replies.reverse();
        assert!(belongs_to_sender(&answer, n, limit));
        let index = answer.branch_index();
        assert_eq!(index.checked_branch_count(), Some(n));
        for b in answer.branches() {
            assert_eq!(index.get(b.index).unwrap(), b);
        }
        assert!(index.get(n).is_none());
        if n == 512 {
            let removed = answer.replies.remove(0);
            assert!(!belongs_to_sender(&answer, n, limit));
            answer.replies.insert(0, removed);
            let (left, right) = answer.replies.split_at_mut(n - 1);
            std::mem::swap(&mut left[n - 2].result, &mut right[0].result);
            assert!(!belongs_to_sender(&answer, n, limit));
        }
    }
}

#[test]
fn reply_index_keeps_run_identity_and_first_occurrence() {
    let twin = hosts();
    let mut answer = Executor::new(&twin).run(&request(&twin, 30)).unwrap();
    answer.runs.push(answer.runs[0].clone());
    let mut repeated = answer.replies[0].clone();
    repeated.result = ReplyResult::NotRun("separate run".into());
    answer.replies.push(repeated.clone());
    repeated.run = 1;
    answer.replies.push(repeated);
    let replies = answer.reply_index();
    let index = answer.branch_index();
    for b in answer.branches() {
        assert_eq!(index.get(b.index).unwrap(), b);
        assert_eq!(replies.get(&b), answer.reply_for(&b));
    }
    assert!(matches!(
        replies.get(&index.get(0).unwrap()),
        Some(ReplyResult::Ran(_))
    ));
    assert!(
        matches!(replies.get(&index.get(4).unwrap()),Some(ReplyResult::NotRun(reason)) if reason=="separate run")
    );
    assert!(replies.get(&index.get(5).unwrap()).is_none());
}
