//! A failed refresh retains the old blob and timestamp, never a current backup.
use rsim_core::{Header, PROTO_TCP, ReasonCode, Verdict};
use rsim_engine::{Answer, Executor, Query};
use rsim_ingest::bgp::{Collected as Section, SessionSections};
use rsim_ingest::bgp_routes::{Capture, ROUTES};
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Estate, Input};
use rsim_ingest::scenario::Layer;
use rsim_store::{Class, Format, SectionEntry, SectionStatus};
use rsim_test_support::delta;
use serde_json::json;
use std::collections::BTreeMap;
use std::net::IpAddr;

const PREFIX: &str = "198.51.100.128/25";
fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

struct Edge {
    name: &'static str,
    subnet: &'static str,
    addr: &'static str,
    primary: &'static str,
    backup: &'static str,
    local: &'static str,
    ingress: &'static str,
    source: &'static str,
}

impl Edge {
    fn device(&self) -> Input {
        let config = json!({
            "interfaces":{"ethernet":{"eth0":{"address":[format!("{}/29",self.addr)]},"eth1":{"address":[format!("{}/25",self.local)]}}},
            "protocols":{"bgp":{
                "system-as":"64501","parameters":{"router-id":self.local},
                "neighbor":{
                    (self.primary):{"remote-as":"64499","address-family":{"ipv4-unicast":{}}},
                    (self.backup):{"remote-as":"64498","address-family":{"ipv4-unicast":{}}}
                }
            }}
        });
        let rows = [
            (self.subnet, "connected", None, "eth0"),
            (self.ingress, "connected", None, "eth1"),
            (PREFIX, "bgp", Some(self.primary), "eth0"),
        ];
        Input::Vyos {
            name: self.name.into(),
            file: format!("{}/config", self.name),
            config: config.to_string().into_bytes(),
            collected: Collected {
                routes: rows
                    .into_iter()
                    .enumerate()
                    .map(|(i, (prefix, protocol, hop, interface))| RouteRow {
                        vrf: "default".into(),
                        prefix: prefix.into(),
                        protocol: protocol.into(),
                        selected: true,
                        next_hop: hop.map(Into::into),
                        interface: Some(interface.into()),
                        kind: None,
                        active: None,
                        span: row_span(self.name, "routes", "b1", i as u64),
                        distance: None,
                        metric: None,
                    })
                    .collect(),
                ..Collected::default()
            },
        }
    }

    fn tables(&self, cycle: u64, stale: bool) -> SessionSections {
        let accepted = |peer: &str, path: &str, pref: u32| {
            json!({"routes":{"answer":{"numRoutes":1,"routes":{(PREFIX):[{
                "valid":true,"bestpath":peer==self.primary,"path":path,"origin":"IGP","nexthops":[{"ip":peer}],
                "metric":0,"weight":0,"locPrf":pref,"community":{"string":"64496:1"}
            }]}}}})
        };
        let data = json!({"default":{
            (self.primary):accepted(self.primary,"64499",200),
            (self.backup):accepted(self.backup,"64498",100)
        }});
        let entry = SectionEntry {
            name: ROUTES.into(),
            command: "peer tables".into(),
            class: Class::Observation,
            format: Format::Json,
            change_hash: None,
            blob: None,
            status: if stale {
                SectionStatus::Old {
                    error: "timeout".into(),
                }
            } else {
                SectionStatus::Fresh
            },
            collected_at: Some(if stale { 100 } else { cycle * 100 }),
        };
        BTreeMap::from([(
            ROUTES.into(),
            Section::Recorded {
                snapshot: cycle,
                requested: None,
                entry: Some(Box::new(entry)),
                bytes: Some(data.to_string().into_bytes()),
                file: format!("{}/bgp_routes", self.name),
            },
        )])
    }

    fn check(&self, e: &Estate, t: &rsim_engine::Twin, cycle: u64, stale: bool) -> Answer {
        let coverage = &e.bgp_coverage[self.name];
        assert_eq!(coverage.cycle, Some(cycle));
        assert_eq!(
            coverage.collected_at,
            Some(if stale { 100 } else { cycle * 100 })
        );
        if stale {
            assert_eq!(coverage.capture, Capture::Stale("timeout".into()));
            assert!(coverage.commands.is_empty());
        } else {
            assert!(matches!(coverage.capture, Capture::Fresh(_)));
            assert_eq!(coverage.commands.len(), 2);
        }
        let b = e.bgp_routing.as_ref().unwrap();
        let seed = b
            .input
            .seeds
            .iter()
            .find(|s| s.device == self.name && s.neighbor == ip(self.backup));
        assert_eq!(seed.is_some(), !stale, "{seed:?}");
        if let Some(seed) = seed {
            let source = format!("{}/bgp_routes", self.name);
            assert!(seed.path.spans.iter().any(|s| s.file.starts_with(&source)));
        }

        let h = Header::request(ip(self.source), ip("198.51.100.130"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(0x02);
        let q = Query::path(t, &h).with_ingress(self.name, "eth1");
        let answer = Executor::new(t).run(&q).unwrap();
        assert!(answer.branch_count() > 0);
        for (index, branch) in answer.branches().enumerate() {
            let name = format!("{}/route", self.name);
            let route = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == name)
                .unwrap();
            let Verdict::Unknown(why) = branch.verdict else {
                panic!("{branch:?}")
            };
            if stale {
                assert!(!route.reason.detail.contains("via "), "{route:?}");
                assert!(why.detail.contains(self.backup), "{why:?}");
            } else {
                assert!(
                    route
                        .reason
                        .detail
                        .contains(&format!("via {} on eth0", self.backup)),
                    "{route:?}"
                );
                assert_eq!(why.code, ReasonCode::IncompleteTable);
                assert!(why.detail.contains(self.backup), "{why:?}");
            }
            assert!(answer.reply_of(index).is_none());
        }
        answer
    }
}

#[test]
fn expired_route_section_cannot_supply_a_backup_or_stale_an_independent_device() {
    let edges = [
        Edge {
            name: "west",
            subnet: "203.0.113.0/29",
            addr: "203.0.113.1",
            primary: "203.0.113.2",
            backup: "203.0.113.3",
            local: "192.0.2.1",
            ingress: "192.0.2.0/25",
            source: "192.0.2.7",
        },
        Edge {
            name: "east",
            subnet: "203.0.113.8/29",
            addr: "203.0.113.9",
            primary: "203.0.113.10",
            backup: "203.0.113.11",
            local: "192.0.2.129",
            ingress: "192.0.2.128/25",
            source: "192.0.2.137",
        },
    ];
    let devices = edges.iter().map(Edge::device).collect::<Vec<_>>();
    let layers = edges
        .iter()
        .map(|d| {
            Layer::parse(&format!(
                "session-down bgp {} default {}",
                d.name, d.primary
            ))
            .unwrap()
        })
        .collect::<Vec<_>>();
    for cycle in 1..=3 {
        let stale = |d: &Edge| cycle == 2 && d.name == "west";
        let tables = edges
            .iter()
            .map(|d| (d.name.into(), d.tables(cycle, stale(d))))
            .collect();
        let snapshot = estate::assemble_with(devices.clone(), &tables);
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
        let full =
            estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &twin,
            devices.clone(),
            &tables,
            &BTreeMap::new(),
            &layers,
        )
        .unwrap();
        let held_twin = delta::same(&full, &held, &twin).unwrap();
        let full_twin = full.builder.clone().build().unwrap();
        assert_eq!(full.bgp_coverage, held.bgp_coverage);
        for d in &edges {
            delta::same_path(
                &d.check(&full, &full_twin, cycle, stale(d)),
                &d.check(&held, &held_twin, cycle, stale(d)),
            );
        }
    }
}
