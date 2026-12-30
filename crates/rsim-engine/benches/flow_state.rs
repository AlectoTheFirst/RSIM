//! Measure state retained across a fork and the cost of committing a new
//! session in no children, one child or all children. Validate replies first.

#![allow(unsafe_code)]

use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::{
    DeviceId, FieldValue, FlowState, Header, HeaderField, PROTO_UDP, PacketSet, Rewrite, Session,
    SessionDirection, SetArena,
};

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

#[path = "support/sessions.rs"]
mod sessions;

const WIDTH: usize = 16;

fn binding(entry: &PacketSet, commit: &PacketSet) -> Session {
    let (entry_flow, commit_flow) = entry.session_binding(commit);
    Session {
        entry_flow,
        commit_flow,
        translated: entry != commit,
        vrf: Some("default".into()),
        ingress_interface: Some("inside".into()),
        created_by: "commit".into(),
    }
}

fn measure(depth: usize, nat: bool, counted: bool) {
    let arena = SetArena::standalone();
    let request = Header::request(
        "192.0.2.1".parse().unwrap(),
        "203.0.113.53".parse().unwrap(),
        PROTO_UDP,
    )
    .with_src_port(40000)
    .with_dst_port(53);
    let input = PacketSet::single(&arena, &request);
    let mut packets = input.clone();
    let mut state = FlowState::new();
    let mut devices = Vec::new();
    for i in 1..=depth {
        let out = if nat {
            state.allocate_address(HeaderField::SrcIp, "pool".into());
            packets.rewrite(&Rewrite {
                src_ip: Some(FieldValue::Known(
                    format!("198.51.100.{i}").parse().unwrap(),
                )),
                ..Default::default()
            })
        } else {
            packets.clone()
        };
        let dev = DeviceId::new(format!("firewall-{i}"));
        let (next, index) = state.with_session(&dev, binding(&packets, &out));
        assert_eq!(index, 0);
        state = next;
        packets = out;
        devices.push(dev);
    }
    let edge = DeviceId::new("edge");
    let extra = binding(&packets, &packets);
    for writers in [0, 1, WIDTH] {
        let fork = || {
            (0..WIDTH)
                .map(|child| {
                    if child < writers {
                        state.with_session(&edge, extra.clone()).0
                    } else {
                        state.clone()
                    }
                })
                .collect::<Vec<_>>()
        };
        let children = fork();
        for (i, child) in children.iter().enumerate() {
            assert_eq!(child.session_count(), depth + usize::from(i < writers));
            assert_eq!(child.session(&edge, 0).is_some(), i < writers);
        }
        assert!(state.session(&edge, 0).is_none());
        // Check a mutated sibling and an untouched one if both exist.
        for i in [0, WIDTH - 1] {
            let mut reply = packets.reply();
            let mut back = children[i].clone();
            back.start_reply();
            for dev in (i < writers)
                .then_some(&edge)
                .into_iter()
                .chain(devices.iter().rev())
            {
                let part = back.match_session(dev, 0, &reply, SessionDirection::Reply, true);
                assert!(
                    part.uncertain.is_empty()
                        && part.ambiguous.is_empty()
                        && part.unmatched.is_empty()
                );
                assert!(!part.matched.is_empty());
                reply = part.matched;
                back = back.matched(dev, 0, SessionDirection::Reply, false);
            }
            assert_eq!(reply, input.reply());
        }
        assert_eq!(arena.fault(), None);
        drop(children);
        let before = capped::reset_peak();
        if counted {
            let children = black_box(fork());
            let live = capped::LIVE.load(Ordering::Relaxed) - before;
            let peak = capped::PEAK.load(Ordering::Relaxed) - before;
            println!("depth={depth} nat={nat} writers={writers} live={live} peak={peak}");
            drop(children);
        } else {
            let start = Instant::now();
            for _ in 0..1000 {
                black_box(fork());
            }
            let ns = start.elapsed().as_nanos();
            println!("depth={depth} nat={nat} writers={writers} ns={ns}");
        }
    }
}

fn main() {
    let counted = std::env::var("RSIM_STATE_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(counted, Ordering::Relaxed);
    run::report("flow_state", counted, false);
    for width in [1, 4, 16] {
        let twin = sessions::model(width);
        let query = sessions::query(&twin);
        let exec = rsim_engine::Executor::new(&twin);
        sessions::check(&exec.run(&query).unwrap(), width);
        for sample in 0..if counted { 1 } else { 6 } {
            let before = capped::reset_peak();
            let start = Instant::now();
            let answer = black_box(exec.run(&query).unwrap());
            let elapsed = start.elapsed();
            let live = capped::LIVE.load(Ordering::Relaxed) - before;
            let peak = capped::PEAK.load(Ordering::Relaxed) - before;
            sessions::check(&answer, width);
            if counted {
                println!("width={width} live={live} peak={peak}");
            } else {
                println!("width={width} sample={sample} ns={}", elapsed.as_nanos());
            }
        }
    }
    for depth in [0, 1, 4, 8] {
        for nat in [false, true] {
            measure(depth, nat, counted);
        }
    }
}
