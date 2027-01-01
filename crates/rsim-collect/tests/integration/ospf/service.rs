//! Two point-to-point neighbours. The ASBR redistributes its second
//! interface while a separate static route carries the return traffic.

use super::*;
use rsim_cli::model::{Loaded, load_store_at};
use rsim_contract::table::Selection;
use rsim_routing::{
    Platform,
    ospf::{OspfProfile, compute},
};
use serde_json::json;

const EXTERNAL: &str = "ospf_lsdb_external";
const PREFIX: &str = "203.0.113.64/26";

fn reply(t: &FakeTransport, router: u8, name: &str, text: &str) {
    t.reply(
        &format!("r{router}"),
        &command(Vendor::Iosxe, name),
        Ok(text.as_bytes().to_vec()),
    );
}

fn routers(t: &FakeTransport) {
    t.reply_else(TransportError::Command(
        "% Invalid input detected at '^' marker.".into(),
    ));
    let mut links = String::new();
    for (n, peer) in [(1, 2), (2, 1)] {
        links.push_str(&format!(
            "  LS age: 100
  LS Type: Router Links
  Link State ID: 198.51.100.{n}
  Advertising Router: 198.51.100.{n}
  LS Seq Number: 80000001
  Checksum: 0x1A2B
  Number of Links: 2

    Link connected to: another Router (point-to-point)
     (Link ID) Neighboring Router ID: 198.51.100.{peer}
     (Link Data) Router Interface address: 192.0.2.{n}
       TOS 0 Metrics: 10

    Link connected to: a Stub Network
     (Link ID) Network/subnet number: 192.0.2.0
     (Link Data) Network Mask: 255.255.255.252
       TOS 0 Metrics: 10

"
        ));
    }
    for (n, peer) in [(1, 2), (2, 1)] {
        let header = format!("OSPF Router with ID (198.51.100.{n}) (Process ID 1)\n\n");
        let answer = |name, text: &str| reply(t, n, name, text);
        answer(
            "version",
            &include_str!("../../fixtures/iosxe/version.txt").replace("HOST", &format!("r{n}")),
        );
        let mut interfaces = String::new();
        for port in [1, 2] {
            interfaces.push_str(&format!(
                "GigabitEthernet{port} is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 0000.5e00.53{port}{n} (bia 0000.5e00.53{port}{n})
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation ARPA, loopback not set
"
            ));
        }
        answer("interfaces", &interfaces);
        answer(
            "lldp",
            &format!(
                "------------------------------------------------
Local Intf: Gi1
Chassis id: 0000.5e00.531{peer}
Port id: Gi1
System Name: r{peer}

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 100 seconds
System Capabilities: R
Enabled Capabilities: R

Total entries displayed: 1
"
            ),
        );
        answer(
            "arp",
            &format!(
                "Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.0.2.{peer}              0   0000.5e00.531{peer}  ARPA   GigabitEthernet1
"
            ),
        );
        answer("rib", "Gateway of last resort is not set\n");
        answer(
            "ospf",
            &format!(" Routing Process \"ospf 1\" with ID 198.51.100.{n}\n Area BACKBONE(0)\n"),
        );
        answer(
            "ospf_interfaces",
            &format!(
                "GigabitEthernet1 is up, line protocol is up
  Internet Address 192.0.2.{n}/30, Area 0, Attached via Interface Enable
  Process ID 1, Router ID 198.51.100.{n}, Network Type POINT_TO_POINT, Cost: 10
  Transmit Delay is 1 sec, State POINT_TO_POINT
"
            ),
        );
        answer(
            "ospf_neighbors",
            &format!(
                "Neighbor ID     Pri   State           Dead Time   Address         Interface
198.51.100.{peer}      0   FULL/  -        00:00:35    192.0.2.{peer}       GigabitEthernet1
"
            ),
        );
        answer(
            "ospf_lsdb_router",
            &format!("{header}Router Link States (Area 0)\n\n{links}"),
        );
        for name in [
            "ospf_lsdb_network",
            "ospf_lsdb_asbr_summary",
            "ospf_lsdb_summary",
            "ospf_lsdb_nssa_external",
        ] {
            answer(name, &header);
        }
    }
}

fn advertise(t: &FakeTransport, kind: Option<u8>) {
    advertise_tagged(t, kind, None)
}

fn advertise_tagged(t: &FakeTransport, kind: Option<u8>, tag: Option<u32>) {
    let clause = tag.map_or_else(String::new, |v| format!(" tag {v}"));
    for n in [1, 2] {
        let (addr, mask, connected, settings) = if n == 1 {
            (
                "198.18.0.1",
                "255.255.255.0",
                "198.18.0.0/24",
                String::new(),
            )
        } else {
            let rule = kind
                .map(|v| {
                    format!(" redistribute connected metric 20 metric-type {v}{clause} subnets\n")
                })
                .unwrap_or_default();
            (
                "203.0.113.65",
                "255.255.255.192",
                PREFIX,
                format!("{rule}!\nip route 198.18.0.0 255.255.255.0 192.0.2.1\n"),
            )
        };
        reply(
            t,
            n,
            "config",
            &format!(
                "hostname r{n}
ip routing
interface GigabitEthernet1
 ip address 192.0.2.{n} 255.255.255.252
 ip ospf network point-to-point
 ip ospf 1 area 0
 ip ospf cost 10
 no shutdown
!
interface GigabitEthernet2
 ip address {addr} {mask}
 no shutdown
!
router ospf 1
 router-id 198.51.100.{n}
{settings}!
end
"
            ),
        );
        let mut rib = format!(
            "Gateway of last resort is not set

C        192.0.2.0/30 is directly connected, GigabitEthernet1
L        192.0.2.{n}/32 is directly connected, GigabitEthernet1
C        {connected} is directly connected, GigabitEthernet2
L        {addr}/32 is directly connected, GigabitEthernet2
"
        );
        if n == 2 {
            rib.push_str("S        198.18.0.0/24 [1/0] via 192.0.2.1\n");
        } else if let Some(v) = kind {
            let total = if v == 1 { 30 } else { 20 };
            rib.push_str(&format!(
                "O E{v}     {PREFIX} [110/{total}] via 192.0.2.2, 00:00:15, GigabitEthernet1\n"
            ));
        }
        reply(t, n, "rib_global", &rib);
    }
}

fn packet(model: &Loaded, dst: &str, live: bool) {
    let args = json!({"topology":"lab", "ingress":"r1/GigabitEthernet2",
        "source.ip":"198.18.0.1", "source.port":40000, "destination.ip":dst,
        "destination.port":443, "network.transport":"tcp", "reply":true});
    let input = rsim_cli::args::query(args.as_object().unwrap(), &[]).unwrap();
    let answer = rsim_cli::service::path(&input, model).unwrap().answer;
    let [branch] = answer.branches.as_slice() else {
        panic!("{answer:?}")
    };
    if !live {
        assert_eq!(branch.verdict.kind, "drop", "{branch:?}");
        assert_eq!(branch.verdict.reason.as_ref().unwrap().code, "no_route");
        assert!(answer.replies.is_empty());
        return;
    }
    assert_eq!(branch.verdict.kind, "deliver", "{branch:?}");
    assert_eq!(
        branch
            .verdict
            .destination
            .as_ref()
            .unwrap()
            .device
            .as_deref(),
        Some("r2")
    );
    if dst != "192.0.2.2" {
        let step = branch
            .steps
            .iter()
            .find(|s| s.function == "r1/route")
            .unwrap();
        assert!(step.reason.detail.contains("192.0.2.2"), "{step:?}");
        assert!(step.reason.detail.contains("ospf"), "{step:?}");
    }
    let [reply] = answer.replies.as_slice() else {
        panic!("{answer:?}")
    };
    assert_eq!(reply.forward_branch, branch.index);
    assert!(reply.ran);
    let [back] = reply.answer.as_ref().unwrap().branches.as_slice() else {
        panic!("{reply:?}")
    };
    assert_eq!(back.verdict.kind, "deliver", "{back:?}");
    assert_eq!(
        back.verdict.destination.as_ref().unwrap().device.as_deref(),
        Some("r1")
    );
    let step = back
        .steps
        .iter()
        .find(|s| s.function == "r2/route")
        .unwrap();
    assert!(step.reason.detail.contains("192.0.2.1"), "{step:?}");
}

fn check_guard(model: &Loaded, kind: Option<u8>, conflict: bool, reports: usize) {
    let sel = Selection {
        filters: [("device".into(), vec!["r1".into()])].into(),
        columns: Some(
            ["key", "category", "collected", "provenance"]
                .map(str::to_owned)
                .into(),
        ),
        ..Selection::default()
    };
    let page = rsim_cli::tables::show("lab", model, "ospf-guard", &sel).unwrap();
    let rows = page
        .rows
        .iter()
        .filter(|row| row[0] == "203.0.113.64/26 from 198.51.100.2")
        .collect::<Vec<_>>();
    let Some(kind) = kind else {
        assert!(rows.is_empty(), "{rows:?}");
        return;
    };
    let [row] = rows.as_slice() else {
        panic!("{:?}", page.rows)
    };
    assert_eq!(
        row[1],
        if conflict { "not_computed" } else { "match" },
        "{row:?}"
    );
    assert!(
        row[2]
            .as_str()
            .unwrap()
            .contains(&format!("metric_type {kind}")),
        "{row:?}"
    );
    let sources = row[3]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .filter(|s| s.starts_with("r1/ospf_lsdb_external@"))
        .collect::<Vec<_>>();
    assert_eq!(sources.len(), reports, "{row:?}");
}

fn network(data: &std::path::Path) -> (Arc<FakeTransport>, Collector) {
    let second = Device {
        id: "r2".into(),
        address: "192.0.2.11".into(),
        ..device(Vendor::Iosxe)
    };
    with_routers(data, vec![device(Vendor::Iosxe), second])
}

fn with_routers(data: &std::path::Path, devices: Vec<Device>) -> (Arc<FakeTransport>, Collector) {
    let store = Store::open(
        data.join("store"),
        rsim_test_support::fixture_store::keys(data),
    )
    .unwrap();
    let transport = Arc::new(FakeTransport::default());
    routers(&transport);
    let collector = Collector::new(
        store,
        Box::new(devices),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(rsim_collect::iosxe::IosxeSource::new(
        transport.clone(),
    )));
    (transport, collector)
}

/// Keep the request and static return path of the two-router case. Use
/// the client-facing network of r1 for a second Full adjacency to r3.
/// The two peers have no shared link.
fn two_peers(data: &std::path::Path) -> (Arc<FakeTransport>, Collector) {
    let devices = (1..=3)
        .map(|id| Device {
            id: format!("r{id}"),
            address: format!("192.0.2.{}", 9 + id),
            ..device(Vendor::Iosxe)
        })
        .collect();
    let (t, collector) = with_routers(data, devices);
    advertise_tagged(&t, Some(2), Some(42));
    let edges = [
        (
            1,
            1,
            2,
            1,
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.0",
            "255.255.255.252",
            30,
        ),
        (
            2,
            1,
            1,
            1,
            "192.0.2.2",
            "192.0.2.1",
            "192.0.2.0",
            "255.255.255.252",
            30,
        ),
        (
            1,
            2,
            3,
            1,
            "198.18.0.1",
            "198.18.0.2",
            "198.18.0.0",
            "255.255.255.0",
            24,
        ),
        (
            3,
            1,
            1,
            2,
            "198.18.0.2",
            "198.18.0.1",
            "198.18.0.0",
            "255.255.255.0",
            24,
        ),
    ];
    let mut links = String::new();
    for n in 1..=3 {
        let count = edges.iter().filter(|e| e.0 == n).count();
        links.push_str(&format!(
            "  LS age: 100
  LS Type: Router Links
  Link State ID: 198.51.100.{n}
  Advertising Router: 198.51.100.{n}
  LS Seq Number: 80000001
  Checksum: 0x1A2B
  Number of Links: {}

",
            count * 2
        ));
        let mut config = format!("hostname r{n}\nip routing\n");
        let mut ospf = String::new();
        let mut lldp = String::new();
        let mut arp = String::from(
            "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n",
        );
        let mut neighbors = String::from(
            "Neighbor ID     Pri   State           Dead Time   Address         Interface\n",
        );
        for &(_, port, peer, far, local, remote, net, mask, len) in
            edges.iter().filter(|e| e.0 == n)
        {
            links.push_str(&format!(
                "    Link connected to: another Router (point-to-point)
     (Link ID) Neighboring Router ID: 198.51.100.{peer}
     (Link Data) Router Interface address: {local}
       TOS 0 Metrics: 10

    Link connected to: a Stub Network
     (Link ID) Network/subnet number: {net}
     (Link Data) Network Mask: {mask}
       TOS 0 Metrics: 10

"
            ));
            config.push_str(&format!(
                "interface GigabitEthernet{port}
 ip address {local} {mask}
 ip ospf network point-to-point
 ip ospf 1 area 0
 ip ospf cost 10
 no shutdown
!
"
            ));
            ospf.push_str(&format!(
                "GigabitEthernet{port} is up, line protocol is up
  Internet Address {local}/{len}, Area 0, Attached via Interface Enable
  Process ID 1, Router ID 198.51.100.{n}, Network Type POINT_TO_POINT, Cost: 10
  Transmit Delay is 1 sec, State POINT_TO_POINT
"
            ));
            neighbors.push_str(&format!("198.51.100.{peer}      0   FULL/  -        00:00:35    {remote}       GigabitEthernet{port}\n"));
            arp.push_str(&format!("Internet  {remote}              0   0000.5e00.53{far}{peer}  ARPA   GigabitEthernet{port}\n"));
            lldp.push_str(&format!(
                "------------------------------------------------
Local Intf: Gi{port}
Chassis id: 0000.5e00.531{peer}
Port id: Gi{far}
System Name: r{peer}

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 100 seconds
System Capabilities: R
Enabled Capabilities: R

"
            ));
        }
        if n != 2 {
            config.push_str(&format!(
                "router ospf 1\n router-id 198.51.100.{n}\n!\nend\n"
            ));
            reply(&t, n, "config", &config);
        }
        lldp.push_str(&format!("Total entries displayed: {count}\n"));
        reply(&t, n, "lldp", &lldp);
        reply(&t, n, "arp", &arp);
        reply(&t, n, "ospf_interfaces", &ospf);
        reply(&t, n, "ospf_neighbors", &neighbors);
    }
    reply(
        &t,
        3,
        "version",
        &include_str!("../../fixtures/iosxe/version.txt").replace("HOST", "r3"),
    );
    reply(
        &t,
        3,
        "interfaces",
        "GigabitEthernet1 is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 0000.5e00.5313 (bia 0000.5e00.5313)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation ARPA, loopback not set
",
    );
    reply(&t, 3, "rib", "Gateway of last resort is not set\n");
    reply(
        &t,
        3,
        "rib_global",
        "Gateway of last resort is not set

C        198.18.0.0/24 is directly connected, GigabitEthernet1
L        198.18.0.2/32 is directly connected, GigabitEthernet1
O        192.0.2.0/30 [110/20] via 198.18.0.1, 00:00:15, GigabitEthernet1
O E2     203.0.113.64/26 [110/20] via 198.18.0.1, 00:00:15, GigabitEthernet1
",
    );
    reply(
        &t,
        3,
        "ospf",
        " Routing Process \"ospf 1\" with ID 198.51.100.3\n Area BACKBONE(0)\n",
    );
    for n in 1..=3 {
        let header = format!("OSPF Router with ID (198.51.100.{n}) (Process ID 1)\n\n");
        reply(
            &t,
            n,
            "ospf_lsdb_router",
            &format!("{header}Router Link States (Area 0)\n\n{links}"),
        );
        if n == 3 {
            for name in [
                "ospf_lsdb_network",
                "ospf_lsdb_asbr_summary",
                "ospf_lsdb_summary",
                "ospf_lsdb_nssa_external",
            ] {
                reply(&t, n, name, &header);
            }
        }
    }
    (t, collector)
}

#[tokio::test(start_paused = true)]
async fn the_published_external_and_its_guard_preserve_the_request_and_return_owner() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let (transport, mut collector) = network(&data);
    let original = fixture("iosxe", EXTERNAL).replace("198.51.100.3", "198.51.100.2");
    let partial = original.replace("Metric Type: 1", "Metric Type: unread");
    let complete = original.replace("LS age: 100", "LS age: 1000");
    let mut initial = None;
    let mut router_blob = None;
    for (kind, age, expected) in [
        (Some(1), 1001, Some(30)),
        (Some(1), 1000, None),
        (Some(1), 1001, Some(30)),
        (Some(2), 100, Some(20)),
        (None, 3600, None),
        (Some(1), 1001, Some(30)),
    ] {
        transport.clear_log();
        advertise(&transport, kind);
        let peer = match kind {
            Some(1) => original.clone(),
            Some(2) => original
                .replace("Metric Type: 1", "Metric Type: 2")
                .replace("0x1A2B", "0xFAB2"),
            None => original
                .replace("LS age: 100", "LS age: 3600")
                .replace("80000001", "80000002"),
            _ => unreachable!(),
        };
        let observed = if kind == Some(1) {
            let other = original
                .replace("LS age: 100", &format!("LS age: {age}"))
                .replace("Metric: 20", "Metric: 30");
            format!("{partial}\n{complete}\n{other}")
        } else if kind == Some(2) {
            format!("{original}\n{peer}")
        } else {
            format!("{peer}\n{original}")
        };
        reply(&transport, 1, EXTERNAL, &observed);
        reply(
            &transport,
            2,
            EXTERNAL,
            &peer.replace(
                "Router with ID (198.51.100.1)",
                "Router with ID (198.51.100.2)",
            ),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        let cycle = collector.run_cycle().await.unwrap().snapshot.unwrap();
        initial.get_or_insert(cycle);
        for id in ["r1", "r2"] {
            for command in [
                "show ip ospf database external",
                "show ip ospf database router",
                "show ip ospf neighbor",
                "show ip route",
            ] {
                assert!(
                    transport
                        .log()
                        .contains(&(id.to_owned(), command.to_owned())),
                    "{id} {command}"
                );
            }
        }
        let snap = collector.store().latest().unwrap().unwrap();
        assert_eq!(snap.manifest.cycle, cycle);
        let section = snap.devices["r1"].section("ospf_lsdb_router").unwrap();
        assert_eq!(*router_blob.get_or_insert(section.blob), section.blob);
        let devices = reader::of_snapshot(collector.store(), &snap).unwrap();
        let db = devices["r1"].of(Version::V2, "default").next().unwrap();
        let spf = compute(db, db.router_id.unwrap(), &OspfProfile::of(Platform::Iosxe));
        let route = spf.route(PREFIX.parse().unwrap());
        assert_eq!(route.is_some(), kind.is_some());
        if let Some(route) = route {
            assert_eq!(route.known_metric(), expected, "{route:?}");
            assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
        }
        let model = load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
        let reports = match age {
            1000 => 3,
            1001 => 2,
            _ => 1,
        };
        check_guard(&model, kind, age == 1000, reports);
        packet(&model, "203.0.113.65", kind.is_some());
        packet(&model, "192.0.2.2", true);
        let first = load_store_at(data.to_str().unwrap(), initial, &[]).unwrap();
        check_guard(&first, Some(1), false, 2);
        packet(&first, "203.0.113.65", true);
    }
}

#[tokio::test(start_paused = true)]
async fn only_the_same_instance_on_a_reciprocal_full_peer_supplies_a_missing_e_bit() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let (transport, mut collector) = network(&data);
    advertise(&transport, Some(1));
    let local = fixture("iosxe", EXTERNAL).replace("198.51.100.3", "198.51.100.2");
    let peer = local.replace(
        "Router with ID (198.51.100.1)",
        "Router with ID (198.51.100.2)",
    );
    reply(
        &transport,
        1,
        EXTERNAL,
        &local.replace("Metric Type: 1", "Metric Type: unread"),
    );
    let mut local_blob = None;
    let mut first = None;
    for (state, checksum, expected) in [
        ("FULL", "1A2B", Some(30)),
        ("FULL", "1A2C", None),
        ("FULL", "1A2B", Some(30)),
        ("INIT", "1A2B", None),
        ("FULL", "1A2B", Some(30)),
    ] {
        reply(
            &transport,
            2,
            "ospf_neighbors",
            &format!(
                "Neighbor ID     Pri   State           Dead Time   Address         Interface
198.51.100.1      0   {state}/  -        00:00:35    192.0.2.1       GigabitEthernet1
"
            ),
        );
        reply(&transport, 2, EXTERNAL, &peer.replace("1A2B", checksum));
        tokio::time::advance(Duration::from_secs(60)).await;
        let cycle = collector.run_cycle().await.unwrap().snapshot.unwrap();
        first.get_or_insert(cycle);
        let snap = collector.store().latest().unwrap().unwrap();
        let blob = snap.devices["r1"].section(EXTERNAL).unwrap().blob.unwrap();
        assert_eq!(*local_blob.get_or_insert(blob), blob);
        let devices = reader::of_snapshot(collector.store(), &snap).unwrap();
        let db = devices["r1"].of(Version::V2, "default").next().unwrap();
        let spf = compute(db, db.router_id.unwrap(), &OspfProfile::of(Platform::Iosxe));
        let route = spf.route(PREFIX.parse().unwrap()).unwrap();
        assert_eq!(route.known_metric(), expected, "{state} {checksum}");
        assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
        assert!(
            route
                .spans
                .iter()
                .any(|s| s.file.starts_with("r1/ospf_lsdb_external@"))
        );
        assert_eq!(
            route
                .spans
                .iter()
                .any(|s| s.file.starts_with("r2/ospf_lsdb_external@")),
            expected.is_some()
        );

        // With Full adjacency the configured external and the RIB
        // independently prove the same forwarding and reply. A different
        // peer instance cannot certify agreement on the metric type.
        if state == "FULL" {
            let model = load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
            let row = model.ospf_guard["r1"]
                .iter()
                .find(|r| r.key == "203.0.113.64/26 from 198.51.100.2")
                .unwrap();
            assert_eq!(
                row.category.name(),
                if expected.is_some() {
                    "match"
                } else {
                    "not_computed"
                }
            );
            assert_eq!(row.collected_spans, route.spans);
            packet(&model, "203.0.113.65", true);
        }
        let pinned = load_store_at(data.to_str().unwrap(), first, &[]).unwrap();
        let row = pinned.ospf_guard["r1"]
            .iter()
            .find(|r| r.key == "203.0.113.64/26 from 198.51.100.2")
            .unwrap();
        assert_eq!(row.category.name(), "match");
        assert_eq!(row.collected_spans.len(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn two_full_peers_can_change_the_tag_while_each_still_ties_the_receiver() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let (transport, mut collector) = two_peers(&data);
    let external = fixture("iosxe", EXTERNAL)
        .replace("198.51.100.3", "198.51.100.2")
        .replace(
            "Metric Type: 1 (Comparable directly to link state metric)",
            "Metric Type: 2",
        );
    let mut matched = None;
    let mut first = None;
    // At r1 both copies are within 900 seconds of age 500. Only
    // the comparison of the two neighbours changes. Neither can
    // assert a tag for the other. The E2 metric stays at 20.
    for (a, b, c, expected, publish) in [
        (500, 100, 999, None, true),
        (500, 100, 1000, None, false),
        (500, 100, 1001, Some(42), true),
        (500, 100, 1002, Some(42), false),
        (500, 100, 1000, None, true),
        (500, 1001, 100, Some(7), true),
        (500, 1000, 100, None, true),
        (500, 100, 1001, Some(42), true),
        (500, 100, 100, None, true),
        // Changing the local clock excludes r3. With its previous
        // age of 100, r2 would be lost too. Keep its actual age 500.
        (1001, 500, 100, Some(42), true),
    ] {
        for (router, age, tag) in [(1, a, None), (2, b, Some(42)), (3, c, Some(7))] {
            let report = external
                .replace(
                    "Router with ID (198.51.100.1)",
                    &format!("Router with ID (198.51.100.{router})"),
                )
                .replace("LS age: 100", &format!("LS age: {age}"))
                .replace(
                    "External Route Tag: 0",
                    &tag.map_or_else(String::new, |t| format!("External Route Tag: {t}")),
                );
            reply(&transport, router, EXTERNAL, &report);
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        let result = collector.run_cycle().await.unwrap();
        assert_eq!(result.snapshot.is_some(), publish, "{b} {c}");
        let snap = collector.store().latest().unwrap().unwrap();
        let cycle = snap.manifest.cycle;
        first.get_or_insert(cycle);
        if expected == Some(42) {
            matched.get_or_insert(cycle);
        }
        let devices = reader::of_snapshot(collector.store(), &snap).unwrap();
        let db = devices["r1"].of(Version::V2, "default").next().unwrap();
        let spf = compute(db, db.router_id.unwrap(), &OspfProfile::of(Platform::Iosxe));
        let route = spf.route(PREFIX.parse().unwrap()).unwrap();
        assert_eq!(route.tag, expected, "{b} {c}");
        assert_eq!(route.known_metric(), Some(20));
        assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
        let model = load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
        let row = model.ospf_guard["r1"]
            .iter()
            .find(|r| r.key == "203.0.113.64/26 from 198.51.100.2")
            .unwrap();
        assert_eq!(
            row.category.name(),
            match expected {
                None => "not_computed",
                Some(42) => "match",
                Some(_) => "differ",
            }
        );
        assert_eq!(row.collected_spans, route.spans);
        for (device, present) in [
            ("r1", true),
            ("r2", expected != Some(7)),
            ("r3", expected != Some(42)),
        ] {
            assert_eq!(
                route
                    .spans
                    .iter()
                    .any(|s| s.file.starts_with(&format!("{device}/ospf_lsdb_external@"))),
                present,
                "{b} {c} {:?}",
                route.spans
            );
        }
        packet(&model, "203.0.113.65", true);
        packet(&model, "192.0.2.2", true);
    }
    for (cycle, category) in [
        (first.unwrap(), "not_computed"),
        (matched.unwrap(), "match"),
    ] {
        let pin = load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
        let row = pin.ospf_guard["r1"]
            .iter()
            .find(|r| r.key == "203.0.113.64/26 from 198.51.100.2")
            .unwrap();
        assert_eq!(row.category.name(), category);
        packet(&pin, "203.0.113.65", true);
    }
}

#[tokio::test(start_paused = true)]
async fn a_disputed_peer_tag_still_proves_the_external_type_until_the_age_boundary() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let (transport, mut collector) = network(&data);
    advertise(&transport, Some(1));
    let external = fixture("iosxe", EXTERNAL).replace("198.51.100.3", "198.51.100.2");
    let local = external
        .replace("Metric Type: 1", "Metric Type: unread")
        .replace("External Route Tag: 0", "");
    let peer = external
        .replace(
            "Router with ID (198.51.100.1)",
            "Router with ID (198.51.100.2)",
        )
        .replace(
            "External Route Tag: 0",
            "External Route Tag: 7\n        Route Tag: 42",
        );
    let mut first = None;
    for (age, publish) in [
        (999, true),
        (1000, false),
        (1001, true),
        (1002, false),
        (1000, true),
    ] {
        reply(&transport, 1, EXTERNAL, &local);
        reply(
            &transport,
            2,
            EXTERNAL,
            &peer.replace("LS age: 100", &format!("LS age: {age}")),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        let result = collector.run_cycle().await.unwrap();
        assert_eq!(result.snapshot.is_some(), publish, "{age}");
        let snap = collector.store().latest().unwrap().unwrap();
        let cycle = snap.manifest.cycle;
        first.get_or_insert(cycle);
        let devices = reader::of_snapshot(collector.store(), &snap).unwrap();
        let db = devices["r1"].of(Version::V2, "default").next().unwrap();
        let spf = compute(db, db.router_id.unwrap(), &OspfProfile::of(Platform::Iosxe));
        let route = spf.route(PREFIX.parse().unwrap()).unwrap();
        // Adding internal 10 to external 20 is justified for either
        // tag. Beyond 900 seconds, E2 with cost 20 is also possible.
        assert_eq!(route.known_metric(), (age <= 1000).then_some(30));
        assert_eq!(
            route.tag_choices.as_deref(),
            (age <= 1000).then_some([7, 42].as_slice())
        );
        assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
        assert_eq!(
            route
                .spans
                .iter()
                .any(|s| s.file.starts_with("r2/ospf_lsdb_external@")),
            age <= 1000
        );
        if publish {
            let model = load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
            packet(&model, "203.0.113.65", true);
            packet(&model, "192.0.2.2", true);
        }
    }
    let pinned = load_store_at(data.to_str().unwrap(), first, &[]).unwrap();
    let row = pinned.ospf_guard["r1"]
        .iter()
        .find(|r| r.key == "203.0.113.64/26 from 198.51.100.2")
        .unwrap();
    assert_eq!(row.category.name(), "not_computed");
    assert_eq!(row.collected_spans.len(), 2);
    packet(&pinned, "203.0.113.65", true);
}

#[tokio::test(start_paused = true)]
async fn cross_device_age_drift_publishes_only_a_changed_external_comparison() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let (transport, mut collector) = network(&data);
    advertise(&transport, Some(1));
    let local = fixture("iosxe", EXTERNAL).replace("198.51.100.3", "198.51.100.2");
    let peer = local.replace(
        "Router with ID (198.51.100.1)",
        "Router with ID (198.51.100.2)",
    );
    let mut first = None;
    let mut previous = None;
    // The local cost to the ASBR is 10. Its external metric is 20.
    // Without corroboration both E1=30 and E2=20 have the same gateway.
    for (here, there, missing, full, changed) in [
        (100, 100, true, true, "r1 r2"),
        (200, 200, true, true, ""),
        (100, 999, true, true, ""),
        (100, 1000, true, true, ""),
        (100, 1001, true, true, "r2"),
        (100, 1002, true, true, ""),
        (100, 1000, true, true, "r2"),
        (300, 1200, true, true, ""),
        (300, 1201, true, true, "r1 r2"),
        (301, 1202, true, true, ""),
        (301, 1201, true, true, "r1"),
        // A complete local observation is independent of the copy.
        (301, 1201, false, true, "r1"),
        (301, 1202, false, true, ""),
        // Losing Full removes authority regardless of the clock.
        (301, 1202, true, false, "r1 r2"),
        (301, 1201, true, false, ""),
        // Full recovers while the external differs only by age.
        (301, 1202, true, true, "r2"),
        (301, 1201, true, true, "r2"),
    ] {
        let age = |text: &str, value: u32| text.replace("LS age: 100", &format!("LS age: {value}"));
        let mut observation = age(&local, here);
        if missing {
            observation = observation.replace("Metric Type: 1", "Metric Type: unread");
        }
        reply(&transport, 1, EXTERNAL, &observation);
        reply(&transport, 2, EXTERNAL, &age(&peer, there));
        let state = if full { "FULL" } else { "INIT" };
        reply(
            &transport,
            2,
            "ospf_neighbors",
            &format!(
                "Neighbor ID     Pri   State           Dead Time   Address         Interface
198.51.100.1      0   {state}/  -        00:00:35    192.0.2.1       GigabitEthernet1
"
            ),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        let result = collector.run_cycle().await.unwrap();
        let names = result
            .changed
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(names, changed, "{here} {there} missing {missing} {state}");
        assert_eq!(result.snapshot.is_some(), !changed.is_empty());
        let snap = collector.store().latest().unwrap().unwrap();
        let cycle = snap.manifest.cycle;
        first.get_or_insert(cycle);
        if changed.is_empty() {
            assert_eq!(previous, Some(cycle));
        }
        previous = Some(cycle);
        let matched = !missing || (full && here.abs_diff(there) <= 900);
        let devices = reader::of_snapshot(collector.store(), &snap).unwrap();
        let db = devices["r1"].of(Version::V2, "default").next().unwrap();
        let spf = compute(db, db.router_id.unwrap(), &OspfProfile::of(Platform::Iosxe));
        let route = spf.route(PREFIX.parse().unwrap()).unwrap();
        assert_eq!(route.known_metric(), matched.then_some(30));
        assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
        assert_eq!(
            route
                .spans
                .iter()
                .any(|s| s.file.starts_with("r2/ospf_lsdb_external@")),
            missing && matched
        );
        if full && !changed.is_empty() {
            let model = load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
            let guard = model.ospf_guard["r1"]
                .iter()
                .find(|r| r.key == "203.0.113.64/26 from 198.51.100.2")
                .unwrap();
            assert_eq!(
                guard.category.name(),
                if matched { "match" } else { "not_computed" }
            );
            assert_eq!(guard.collected_spans, route.spans);
            packet(&model, "203.0.113.65", true);
            packet(&model, "192.0.2.2", true);
        }
    }
    let pinned = load_store_at(data.to_str().unwrap(), first, &[]).unwrap();
    let guard = pinned.ospf_guard["r1"]
        .iter()
        .find(|r| r.key == "203.0.113.64/26 from 198.51.100.2")
        .unwrap();
    assert_eq!(guard.category.name(), "match");
    assert_eq!(guard.collected_spans.len(), 2);
    packet(&pinned, "203.0.113.65", true);
}

#[tokio::test(start_paused = true)]
async fn the_observed_tag_and_configured_tag_are_independent_of_delivery() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let (transport, mut collector) = network(&data);
    let zero = fixture("iosxe", EXTERNAL).replace("198.51.100.3", "198.51.100.2");
    assert!(zero.contains("External Route Tag: 0"));
    for (configured, reported) in [(7, 7), (7, 42), (42, 42), (0, 0), (7, 7)] {
        advertise_tagged(&transport, Some(1), Some(configured));
        let lsas = zero.replace(
            "External Route Tag: 0",
            &format!("External Route Tag: {reported}"),
        );
        reply(&transport, 1, EXTERNAL, &lsas);
        reply(
            &transport,
            2,
            EXTERNAL,
            &lsas.replace(
                "Router with ID (198.51.100.1)",
                "Router with ID (198.51.100.2)",
            ),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        let cycle = collector.run_cycle().await.unwrap().snapshot.unwrap();
        let snap = collector.store().latest().unwrap().unwrap();
        let devices = reader::of_snapshot(collector.store(), &snap).unwrap();
        let db = devices["r1"].of(Version::V2, "default").next().unwrap();
        let spf = compute(db, db.router_id.unwrap(), &OspfProfile::of(Platform::Iosxe));
        let route = spf.route(PREFIX.parse().unwrap()).unwrap();
        assert_eq!(route.tag, Some(reported));
        assert_eq!(route.known_metric(), Some(30));
        assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
        let model = load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
        let sel = Selection {
            filters: [("device".into(), vec!["r1".into()])].into(),
            columns: Some(
                ["key", "category", "built", "collected"]
                    .map(str::to_owned)
                    .into(),
            ),
            ..Selection::default()
        };
        let page = rsim_cli::tables::show("lab", &model, "ospf-guard", &sel).unwrap();
        let mut rows = page
            .rows
            .iter()
            .filter(|row| row[0] == "203.0.113.64/26 from 198.51.100.2");
        let row = rows.next().unwrap();
        assert!(rows.next().is_none());
        assert_eq!(
            row[1],
            if configured == reported {
                "match"
            } else {
                "differ"
            },
            "{row:?}"
        );
        assert!(
            row[2]
                .as_str()
                .unwrap()
                .ends_with(&format!("tag {configured}")),
            "{row:?}"
        );
        assert!(
            row[3]
                .as_str()
                .unwrap()
                .ends_with(&format!("tag {reported}")),
            "{row:?}"
        );
        packet(&model, "203.0.113.65", true);
        packet(&model, "192.0.2.2", true);

        // The ASBR is the sole origin. Changing the link cost changes
        // the E1 metric from 30 to 31 without changing the next hop.
        let cost = rsim_ingest::scenario::Layer::parse("ospf-cost r1:GigabitEthernet1 11").unwrap();
        let changed = load_store_at(data.to_str().unwrap(), Some(cycle), &[cost]).unwrap();
        packet(&changed, "203.0.113.65", true);
        packet(&changed, "192.0.2.2", true);
    }
}
