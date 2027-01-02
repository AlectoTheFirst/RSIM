//! Independent request checks for the combined benchmark. Run these before
//! replaying each workload and compare every timed response with that run.

use std::collections::BTreeSet;

use rsim_contract::table::Selection;
use rsim_core::{
    Destination, Fragment, Header, HeaderField, PROTO_TCP, PROTO_UDP, PacketSet, Prefix,
    ReasonCode, SetArena, SetSpec, SourceSpan, Verdict,
};
use rsim_engine::{Answer, Executor, Query, ReplyResult, ReturnTarget};

use super::model::{HOSTS, Model, address, device, lan};

#[derive(Clone, Copy, Debug)]
pub enum Work {
    Path,
    Set,
    Page,
}

pub enum Response {
    Trace(Box<Answer>),
    Page(Vec<u8>),
}

impl Response {
    pub fn compare(&self, other: &Self) {
        match (self, other) {
            (Self::Trace(a), Self::Trace(b)) => match a.mode {
                rsim_engine::Mode::Set => {
                    rsim_test_support::delta::same_answer_without_replies(a, b)
                }
                rsim_engine::Mode::Path => rsim_test_support::delta::same_path(a, b),
            },
            (Self::Page(a), Self::Page(b)) => assert_eq!(a, b),
            _ => panic!("request class changed"),
        }
    }

    pub fn counters(&self) -> String {
        match self {
            Self::Trace(a) => format!(
                "branches={} replies={} input_nodes={}",
                a.branch_count(),
                a.replies.len(),
                a.input.arena().local_nodes()
            ),
            Self::Page(bytes) => format!("json_bytes={}", bytes.len()),
        }
    }
}

fn request(site: usize, port: u16) -> Header {
    Header::request(
        address(site, 1, 10).into(),
        address(site, 0, 10).into(),
        PROTO_TCP,
    )
    .with_src_port(40000)
    .with_dst_port(port)
    .with_tcp_flags(2)
}

fn region(site: usize) -> SetSpec {
    SetSpec {
        src_ip: Some(vec![lan(site, 1)]),
        dst_ip: Some(vec![lan(site, 0)]),
        src_port: Some(vec![(40000, 40000)]),
        dst_port: Some(vec![(443, 444)]),
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP), (PROTO_UDP, PROTO_UDP)]),
        fragment: Some(vec![Fragment::Unfragmented]),
        ..Default::default()
    }
}

fn path(model: &Model, site: usize, port: u16) -> Result<Answer, String> {
    let t = &model.loaded.twin;
    let query = Query::path(t, &request(site, port)).with_ingress(device(site, 1), "lan");
    Executor::new(t).run(&query).map_err(|e| e.to_string())
}

impl Work {
    pub fn execute(self, model: &Model) -> Result<Response, String> {
        let t = &model.loaded.twin;
        let trace = match self {
            Self::Path => path(model, 0, 443)?,
            Self::Set => {
                let packets = PacketSet::from_spec(&t.arena(None), &region(0));
                let query = Query::set(packets)
                    .with_ingress(device(0, 1), "lan")
                    .without_reply();
                Executor::new(t).run(&query).map_err(|e| e.to_string())?
            }
            Self::Page => {
                let select = Selection {
                    limit: Some(100),
                    ..Default::default()
                };
                let result = rsim_cli::tables::show("combined", &model.loaded, "fib", &select)
                    .map_err(|e| format!("{e:?}"))?;
                assert_eq!(result.total, model.rows);
                assert_eq!(result.rows.len(), 100);
                return serde_json::to_vec(&result)
                    .map(Response::Page)
                    .map_err(|e| e.to_string());
            }
        };
        Ok(Response::Trace(Box::new(trace)))
    }

    pub fn verify(self, model: &Model) -> Response {
        let response = self.execute(model).expect("reference query must complete");
        match (&response, self) {
            (Response::Trace(a), Self::Path) => verify_path(model, 0, 443, a),
            (Response::Trace(a), Self::Set) => verify_set(model, a),
            (Response::Page(bytes), Self::Page) => {
                let page: rsim_contract::table::TableOut = serde_json::from_slice(bytes).unwrap();
                let mut keys = BTreeSet::new();
                for row in &page.rows {
                    assert_eq!(row[1], "default");
                    assert!(keys.insert((row[0].as_str().unwrap(), row[2].as_str().unwrap())));
                }
                assert_eq!(keys.len(), 100);
                let mut expected = Vec::new();
                // Each site has ten LANs and nine connected hub links.
                for site in 0..2 {
                    for node in 0..10 {
                        for owner in 0..10 {
                            if owner == node || !model.event.withdrawn(site, owner) {
                                expected.push((
                                    device(site, node),
                                    format!("10.0.{}.0/24", 10 * site + owner),
                                ));
                            }
                        }
                        for spoke in 1..10 {
                            if node == 0 || node == spoke {
                                expected.push((
                                    device(site, node),
                                    format!("172.16.0.{}/31", 32 * site + 2 * spoke),
                                ));
                            }
                        }
                    }
                }
                expected.truncate(100);
                let actual = page
                    .rows
                    .iter()
                    .map(|r| {
                        (
                            r[0].as_str().unwrap().to_owned(),
                            r[2].as_str().unwrap().to_owned(),
                        )
                    })
                    .collect::<Vec<_>>();
                assert_eq!(actual, expected, "{:?}", model.event);
                assert!(keys.contains(&("s0000-r0", "10.0.0.0/24")));
                assert_eq!(
                    keys.contains(&("s0000-r1", "10.0.0.0/24")),
                    model.event.reachable(0)
                );
            }
            _ => unreachable!(),
        }
        response
    }
}

fn recipient(site: usize, node: usize, host: u8) -> Verdict {
    Verdict::Deliver(Destination::Endpoint(
        format!("{}-h{host}", device(site, node)).into(),
    ))
}

fn connection(packets: &PacketSet, expected: &Header) {
    use HeaderField::{DstIp, DstPort, Protocol, SrcIp, SrcPort, TcpFlags};
    let fields = [SrcIp, DstIp, Protocol, SrcPort, DstPort, TcpFlags];
    let input = PacketSet::single(packets.arena(), expected);
    assert_eq!(packets.project(&fields), input.project(&fields));
    assert!(packets.arena().fault().is_none());
}

fn verify_path(model: &Model, site: usize, port: u16, result: &Answer) {
    assert_eq!(result.branch_count(), 1);
    let b = result.branches().next().unwrap();
    connection(b.packets, &request(site, port));
    let reachable = model.event.reachable(site);
    if !reachable || port != 443 {
        let reason = if reachable {
            ReasonCode::Denied
        } else {
            ReasonCode::NoRoute
        };
        assert!(
            matches!(b.verdict, Verdict::Drop(r) if r.code == reason),
            "{:?}",
            b.verdict
        );
        assert!(result.replies.is_empty());
        return;
    }
    assert_eq!(b.verdict, &recipient(site, 0, 10));
    let hub = device(site, 0);
    let policy = format!("{hub}/policy");
    let permit = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == policy)
        .unwrap();
    assert_eq!(permit.reason.code, ReasonCode::Permitted);
    assert!(
        permit
            .provenance
            .contains(&SourceSpan::line(format!("{hub}.conf"), 160))
    );
    assert_eq!(result.replies.len(), 1);
    let Some(ReplyResult::Ran(reply)) = result.reply_for(&b) else {
        panic!("missing response");
    };
    assert_eq!(reply.branch_count(), 1);
    let ret = reply.branches().next().unwrap();
    assert_eq!(ret.verdict, &recipient(site, 1, 10));
    let lookup = format!("{hub}/session-lookup");
    assert!(
        ret.steps.iter().any(|s| {
            s.function.as_str() == lookup && s.reason.code == ReasonCode::SessionMatched
        })
    );
    assert_eq!(
        reply.runs[ret.run].return_target(ret.end),
        ReturnTarget::Sender
    );
    let response = Header::request(
        address(site, 0, 10).into(),
        address(site, 1, 10).into(),
        PROTO_TCP,
    )
    .with_src_port(443)
    .with_dst_port(40000)
    .with_tcp_flags(0x12);
    connection(ret.packets, &response);
}

// Within the requested /24s, all and only TCP/443 packets for hosts
// .10 through .14 have an allowed, resolved destination. Other TCP/443
// packets have no neighbour. The policy denies all other originals.
fn verify_set(model: &Model, a: &Answer) {
    let arena = SetArena::standalone();
    let all = PacketSet::from_spec(&arena, &region(0));
    assert_eq!(a.input.copy_to(&arena), all);
    assert!(a.replies.is_empty());
    let permit = SetSpec {
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
        dst_port: Some(vec![(443, 443)]),
        ..region(0)
    };
    let allowed = PacketSet::from_spec(&arena, &permit);
    let mut resolved = all.empty();
    let mut expected = Vec::new();
    if model.event.reachable(0) {
        for n in 10..10 + HOSTS {
            let spec = SetSpec {
                dst_ip: Some(vec![Prefix::host(address(0, 0, n).into())]),
                ..permit.clone()
            };
            let members = PacketSet::from_spec(&arena, &spec);
            resolved = resolved.union(&members);
            expected.push((recipient(0, 0, n), members));
        }
    }
    let mut denied = all.empty();
    let mut absent = all.empty();
    let mut no_route = all.empty();
    let mut seen = all.empty();
    for branch in a.branches() {
        let packets = branch.packets.copy_to(&arena).project_original();
        assert!(!packets.is_empty() && seen.intersect(&packets).is_empty());
        seen = seen.union(&packets);
        match branch.verdict {
            Verdict::Deliver(_) => {
                let (_, remaining) = expected
                    .iter_mut()
                    .find(|(v, _)| v == branch.verdict)
                    .unwrap();
                assert!(packets.is_subset(remaining));
                *remaining = remaining.difference(&packets);
            }
            Verdict::Drop(r) if r.code == ReasonCode::Denied => denied = denied.union(&packets),
            Verdict::Drop(r) if r.code == ReasonCode::NoNeighbour => {
                absent = absent.union(&packets)
            }
            Verdict::Drop(r) if r.code == ReasonCode::NoRoute => {
                no_route = no_route.union(&packets)
            }
            other => panic!("unexpected set result {other:?}"),
        }
    }
    assert_eq!(seen, all);
    if model.event.reachable(0) {
        assert!(expected.iter().all(|(_, p)| p.is_empty()) && no_route.is_empty());
        assert_eq!(denied, all.difference(&allowed));
        assert_eq!(absent, allowed.difference(&resolved));
    } else {
        assert_eq!(no_route, all);
    }
    assert!(arena.fault().is_none());
}

pub const WORK: [Work; 3] = [Work::Path, Work::Set, Work::Page];

pub fn controls(model: &Model, sites: usize) -> [Response; 3] {
    for (site, port) in [(0, 444), (sites - 1, 443)] {
        verify_path(model, site, port, &path(model, site, port).unwrap());
    }
    WORK.map(|work| work.verify(model))
}
