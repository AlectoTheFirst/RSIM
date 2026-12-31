//! Two processes reuse the same router IDs, external prefix, advertising
//! router and link-local next hop. The scopes differ in interface and cost.
//! Loss of one LSDB command does not retract the installed route.

use super::*;
use rsim_cli::model::{Loaded, load_store_at};
use rsim_contract::{table::Selection, twin::TwinJson};
use rsim_routing::Platform;
use serde_json::{Value, json};

const EXTERNAL: &str = "ospfv3_lsdb_external";
const PREFIX: &str = "2001:db8:98::/64";

fn named(vendor: Vendor, section: &str) -> String {
    command(vendor, section)
        .replace("show ipv6 ospf6 ", "show ipv6 ospf6 vrf RED ")
        .replacen("show ospfv3", "show ospfv3 vrf RED", 1)
}

fn network(data: &std::path::Path, vendor: Vendor) -> (Arc<FakeTransport>, Collector) {
    let store = Store::open(
        data.join("store"),
        rsim_test_support::fixture_store::keys(data),
    )
    .unwrap();
    let t = Arc::new(FakeTransport::default());
    load(&t, vendor, vendor.name());
    let source: Arc<dyn Source> = match vendor {
        Vendor::Vyos => {
            let config = json!({
                "system":{"host-name":"r1"},
                "interfaces":{"ethernet":{
                    "eth0":{"address":["2001:db8:1::1/64"]},
                    "eth20":{"address":["2001:db8:2::1/64"],"vrf":"RED"}
                }},
                "protocols":{"ospfv3":{"area":{"0":{}}}},
                "vrf":{"name":{"RED":{"table":"20","protocols":{"ospfv3":{"area":{"0":{}}}}}}}
            });
            set(&t, vendor, "config", &config.to_string());
            Arc::new(rsim_collect::vyos::VyosSource::new(t.clone()))
        }
        #[cfg(feature = "iosxr")]
        Vendor::Iosxr => {
            set(
                &t,
                vendor,
                "config",
                "hostname r1
vrf RED
 address-family ipv6 unicast
 !
!
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:1::1/64
!
interface GigabitEthernet0/1/0/0
 vrf RED
 ipv6 address 2001:db8:2::1/64
!
router ospfv3 1
 area 0
 !
 vrf RED
  area 0
 !
!
",
            );
            set(
                &t,
                vendor,
                "interfaces",
                "GigabitEthernet0/0/0/0 is up, line protocol is up
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
GigabitEthernet0/1/0/0 is up, line protocol is up
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
",
            );
            set(
                &t,
                vendor,
                "vrfs",
                "VRF RED; RD not set; VPN ID not set\nInterfaces:\n  GigabitEthernet0/1/0/0\nAddress family IPV6 Unicast\n",
            );
            Arc::new(rsim_collect::iosxr::IosxrSource::new(t.clone()))
        }
        _ => unreachable!(),
    };
    for name in rsim_collect::ospf::V3 {
        let body = fixture(vendor.name(), name)
            .replace("eth0", "eth20")
            .replace("eth1", "eth21")
            .replace("GigabitEthernet0/0/0/", "GigabitEthernet0/1/0/");
        t.reply("r1", &named(vendor, name), Ok(body.into_bytes()));
    }
    let c = Collector::new(
        store,
        Box::new(vec![device(vendor)]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(source);
    (t, c)
}

fn route_section(vendor: Vendor) -> &'static str {
    if vendor == Vendor::Vyos {
        "routes_ipv6"
    } else {
        "rib_ipv6"
    }
}

fn advertise(t: &FakeTransport, vendor: Vendor, red: u32, serial: u32, denied: bool) {
    let (answer, routes) = if vendor == Vendor::Vyos {
        let mut lsa: Value = serde_json::from_str(&fixture("vyos", EXTERNAL)).unwrap();
        let body = &mut lsa["asScopedLinkStateDb"][0]["lsa"][0];
        body["metric"] = json!(red);
        body["lsSequenceNumber"] = json!(0x8000_0000_u32 + serial);
        let rib = |cost: u32, port: &str| {
            json!({
                (PREFIX):[{"prefix":PREFIX,"protocol":"ospf6","selected":true,"distance":110,"metric":cost,
                    "nexthops":[{"ip":"fe80::2","interfaceName":port,"active":true,"fib":true}]}]
            })
        };
        (
            lsa.to_string(),
            json!({"default":rib(40,"eth0"),"RED":rib(red+20,"eth20")}).to_string(),
        )
    } else {
        let answer = swap(
            "iosxr",
            EXTERNAL,
            &[
                ("Metric: 20", &format!("Metric: {red}")),
                ("80000001", &format!("{:08X}", 0x8000_0000_u32 + serial)),
            ],
        );
        (
            answer,
            format!(
                "VRF: default\n\nGateway of last resort is not set\n\nO E1 {PREFIX}\n      [110/40] via fe80::2, 00:01:00, GigabitEthernet0/0/0/0\n\nVRF: RED\n\nGateway of last resort is not set\n\nO E1 {PREFIX}\n      [110/{}] via fe80::2, 00:01:00, GigabitEthernet0/1/0/0\n",
                red + 20
            ),
        )
    };
    let reply = if denied {
        Err(TransportError::Command("% Permission denied".into()))
    } else {
        Ok(answer.into_bytes())
    };
    t.reply("r1", &named(vendor, EXTERNAL), reply);
    set(t, vendor, route_section(vendor), &routes);
}

fn rows(t: &Loaded, table: &str, vrf: &str, columns: &[&str]) -> Vec<Vec<Value>> {
    let selection = Selection {
        filters: [
            ("device".into(), vec!["r1".into()]),
            ("vrf".into(), vec![vrf.into()]),
        ]
        .into(),
        columns: Some(columns.iter().map(|s| s.to_string()).collect()),
        ..Selection::default()
    };
    let result = rsim_cli::tables::show("lab", t, table, &selection).unwrap();
    assert_eq!(result.twin, t.identity);
    assert!(result.next_cursor.is_none());
    result.rows
}

fn verify(store: &Store, snap: &Snapshot, t: &Loaded, vendor: Vendor, red: u32, denied: bool) {
    assert_eq!(t.identity, TwinJson::snapshot(snap.manifest.time));
    let observed = reader::of_snapshot(store, snap).unwrap();
    let o = &observed["r1"];
    assert_eq!(
        o.outcomes[&Version::V3].outcome,
        if denied {
            Outcome::Partial
        } else {
            Outcome::Complete
        },
        "{:?}",
        o.outcomes[&Version::V3].detail
    );
    let source = |section: &str| {
        let blob = snap.devices["r1"].section(section).unwrap().blob.unwrap();
        format!("r1/{section}@{}:", &blob.to_string()[..12])
    };
    for (vrf, metric) in [("default", 20), ("RED", red)] {
        let available = !denied || vrf == "default";
        let platform = if vendor == Vendor::Vyos {
            Platform::FrrTraditional
        } else {
            Platform::Iosxr
        };
        // Both costs to the ASBR are ten. The E1 route adds the external metric.
        let costs: Vec<_> = reader::routes::OspfRoutes::of(Some(o), vrf, platform)
            .metrics()
            .into_iter()
            .filter(|(p, _)| *p == PREFIX.parse().unwrap())
            .map(|(_, m)| m.unwrap())
            .collect();
        assert_eq!(
            costs,
            available
                .then_some(20 + metric)
                .into_iter()
                .collect::<Vec<_>>(),
            "{vendor:?} {vrf}"
        );
        let mut guard = rows(
            t,
            "ospf-guard",
            vrf,
            &["key", "category", "collected", "provenance"],
        );
        guard.retain(|r| r[0] == "2001:db8:98::/64 from 198.51.100.3");
        assert_eq!(
            guard.len(),
            usize::from(available),
            "{vendor:?} {vrf} {guard:?}"
        );
        if available {
            // No configured ASBR advertises this prefix in our one-device model.
            let r = &guard[0];
            assert_eq!(r[1], "only_collected", "{r:?}");
            let external = r[2].as_str().unwrap();
            assert!(external.contains(&format!("metric {metric}")), "{external}");
            assert!(external.contains("metric_type 1"), "{external}");
            let spans = r[3].as_array().unwrap();
            assert_eq!(spans.len(), 1);
            assert!(
                spans[0].as_str().unwrap().starts_with(&source(EXTERNAL)),
                "{spans:?}"
            );
        }
        if vendor == Vendor::Vyos {
            // The collected route view covers named VRFs even though the
            // VyOS forwarding model currently supports the main table.
            let observed = rows(
                t,
                "routes",
                vrf,
                &[
                    "prefix",
                    "protocol",
                    "selected",
                    "metric",
                    "next_hop",
                    "interface",
                ],
            );
            assert_eq!(observed.len(), 1);
            let port = if vrf == "RED" { "eth20" } else { "eth0" };
            assert_eq!(
                json!(observed[0]),
                json!([PREFIX, "ospf6", true, metric + 20, "fe80::2", port])
            );
        } else {
            let mut fib = rows(
                t,
                "fib",
                vrf,
                &["prefix", "kind", "next_hops", "provenance"],
            );
            fib.retain(|r| r[0] == PREFIX);
            assert_eq!(fib.len(), 1, "{vrf} {fib:?}");
            let r = &fib[0];
            assert_eq!(r[1], "ospf");
            let port = if vrf == "RED" {
                "GigabitEthernet0/1/0/0"
            } else {
                "GigabitEthernet0/0/0/0"
            };
            assert_eq!(r[2], json!([format!("fe80::2@{port}")]));
            assert!(
                r[3].as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s.as_str().unwrap().starts_with(&source("rib_ipv6"))),
                "{r:?}"
            );
        }
    }
}

async fn scheduled(vendor: Vendor) {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let (t, mut c) = network(&data, vendor);
    let load_at = |cycle| load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
    let mut held = None;
    let mut lost = None;
    for (red, serial, denied) in [
        (21, 1, false),
        (22, 2, false),
        (22, 2, true),
        (22, 2, false),
        (21, 3, false),
    ] {
        advertise(&t, vendor, red, serial, denied);
        t.clear_log();
        tokio::time::advance(Duration::from_secs(60)).await;
        let cycle = c.run_cycle().await.unwrap().snapshot.unwrap();
        let sent = t.log();
        for section in rsim_collect::ospf::V3 {
            for cmd in [command(vendor, section), named(vendor, section)] {
                assert!(
                    sent.contains(&("r1".to_string(), cmd)),
                    "{vendor:?} {section}"
                );
            }
        }
        assert!(sent.contains(&("r1".to_string(), command(vendor, route_section(vendor)))));
        let snap = c.store().snapshot(cycle).unwrap();
        let current = load_at(cycle);
        verify(c.store(), &snap, &current, vendor, red, denied);
        let (initial, first) = held.get_or_insert((snap, current));
        verify(c.store(), initial, first, vendor, 21, false);
        if denied {
            lost = Some(cycle);
        }
    }
    // A subsequent read cannot repair the retained denied observation.
    let cycle = lost.unwrap();
    verify(
        c.store(),
        &c.store().snapshot(cycle).unwrap(),
        &load_at(cycle),
        vendor,
        22,
        true,
    );
}

#[tokio::test(start_paused = true)]
async fn frr_retains_named_external_guard_and_selected_route_across_read_loss() {
    scheduled(Vendor::Vyos).await;
}

#[cfg(feature = "iosxr")]
#[tokio::test(start_paused = true)]
async fn xr_retains_named_external_guard_and_scoped_fib_across_read_loss() {
    scheduled(Vendor::Iosxr).await;
}
