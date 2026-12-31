//! A route moves one OSPF domain per transition of the outer solver.
//! Each odd router learns the prefix over eBGP and exports to OSPF.
//! The next even router imports that external into a new BGP session.
//! The two protocols only exchange the completed preceding calculation.

use std::{collections::BTreeMap, path::Path};

use rsim_cli::{
    args, impact,
    model::{Loaded, load_for_changes, load_on, load_store_at},
    service, suites,
};
use rsim_contract::{
    claim::ClaimResult,
    suite::{SuiteFile, SuiteResult},
    table::Selection,
};
use rsim_core::{Destination, ReasonCode, Verdict};
use rsim_engine::{Answer, ReturnTarget};
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_store::{Class, DeviceUpdate, Format, HaSetting, SectionEntry, SectionStatus, Store};
use rsim_test_support::fixture_store;
use serde_json::{Value, json};

const LAST: usize = 129;
const SERVICE: &str = "203.0.113.65";
const ROUTE: &str = "203.0.113.64/26";
const EXPORT: &str = "  redistribute ospf CORE match external\n";
const NETWORK: &str = "  network 203.0.113.64/26\n";
const LAN: &str = "GigabitEthernet0/0/0/2";

fn asn(n: usize) -> usize {
    64512 + n.div_ceil(2)
}

fn section(store: &Store, name: &str, body: &str) -> SectionEntry {
    let blob = store.put_blob(body.as_bytes()).unwrap();
    SectionEntry {
        name: name.into(),
        command: name.into(),
        class: if name == "config" {
            Class::Configuration
        } else {
            Class::Observation
        },
        format: Format::Text,
        blob: Some(blob),
        change_hash: Some(blob),
        status: SectionStatus::Fresh,
        collected_at: Some(1),
    }
}

fn router(store: &Store, n: usize) -> DeviceUpdate {
    let mut config = format!("hostname r{n}\n");
    let mut interfaces = String::new();
    let mut rib = String::from("VRF: default\n\nGateway of last resort is not set\n\n");
    let mut lldp = String::new();
    let mut arp =
        String::from("Address         Age        Hardware Addr   State      Type  Interface\n");
    let mut port = |id: usize, subnet: String, address: usize, peer: Option<usize>| {
        let interface = format!("GigabitEthernet0/0/0/{id}");
        let mask = if peer.is_some() {
            "255.255.255.252"
        } else {
            "255.255.255.0"
        };
        let len = if peer.is_some() { 30 } else { 24 };
        let mac = format!("0200.0000.{n:02x}{id:02x}");
        config += &format!("interface {interface}\n ipv4 address {subnet}.{address} {mask}\n!\n");
        interfaces += &format!(
            "{interface} is up, line protocol is up\n  Hardware is GigabitEthernet, address is {mac} (bia {mac})\n  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)\n"
        );
        rib += &format!(
            "C    {subnet}.0/{len} is directly connected, 1d00h, {interface}\nL    {subnet}.{address}/32 is directly connected, 1d00h, {interface}\n"
        );
        let remote = if let Some(r) = peer {
            let far = 1 - id;
            let other = format!("0200.0000.{r:02x}{far:02x}");
            lldp += &format!(
                "------------------------------------------------\nLocal Interface: {interface}\nChassis id: {other}\nPort id: Gi0/0/0/{far}\nSystem Name: r{r}\n\nHold Time: 120 seconds\nAge: 17 seconds\n"
            );
            other
        } else {
            lldp += &format!(
                "------------------------------------------------\nLocal Interface: {interface}\nChassis id: 0200.0002.{n:02x}01\nPort id: Gi1/0/1\nSystem Name: access{n}\n\nHold Time: 120 seconds\nAge: 17 seconds\n"
            );
            format!("0200.0001.{n:02x}02")
        };
        arp += &format!(
            "{subnet}.{} 00:01:00   {remote}  Dynamic    ARPA  {interface}\n",
            3 - address
        );
    };
    if n > 0 {
        port(0, format!("10.0.{}", n - 1), 2, Some(n - 1));
    }
    if n < LAST {
        port(1, format!("10.0.{n}"), 1, Some(n + 1));
    }
    if n == 1 || n == LAST {
        port(2, format!("198.18.{n}"), 1, None);
    }
    if n == 0 {
        config += "interface Loopback0\n ipv4 address 203.0.113.65 255.255.255.192\n!\nrouter static\n address-family ipv4 unicast\n  198.18.1.0/24 10.0.0.2\n !\n!\n";
        interfaces +=
            "Loopback0 is up, line protocol is up\n  MTU 1500 bytes, BW 0 Kbit (Max: 0 Kbit)\n";
        rib += "C    203.0.113.64/26 is directly connected, 1d00h, Loopback0\nL    203.0.113.65/32 is directly connected, 1d00h, Loopback0\nS    198.18.1.0/24 [1/0] via 10.0.0.2, 1d00h\n";
    }
    let odd = n % 2 == 1;
    let rid = format!("192.0.2.{}", n + 1);
    let local = asn(n);
    if n > 0 && n < LAST {
        config += &format!("router ospf CORE\n router-id {rid}\n");
        if odd {
            config += &format!(" redistribute bgp {local}\n");
        }
        config += &format!(
            " area 0\n  interface GigabitEthernet0/0/0/{}\n   cost 10\n   network point-to-point\n  !\n !\n!\n",
            n % 2
        );
    }
    config += "route-policy PASS\n  pass\nend-policy\n!\n";
    config += &format!("router bgp {local}\n bgp router-id {rid}\n address-family ipv4 unicast\n");
    if !odd && n != 0 {
        config += EXPORT;
    }
    let link = n - n % 2;
    let remote = asn(n ^ 1);
    let address = if odd { 1 } else { 2 };
    config += &format!(
        " !\n neighbor 10.0.{link}.{address}\n  remote-as {remote}\n  address-family ipv4 unicast\n   route-policy PASS in\n   route-policy PASS out\n  !\n !\n!\nend\n"
    );
    DeviceUpdate {
        device: format!("r{n}"),
        vendor: "iosxr".into(),
        collected_at: 1,
        sections: [
            ("config", config),
            ("interfaces", interfaces),
            ("rib", rib),
            ("lldp", lldp),
            ("arp", arp),
        ]
        .into_iter()
        .map(|(name, data)| section(store, name, &data))
        .collect(),
        tables: BTreeMap::new(),
        management_address: None,
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: HaSetting::None,
    }
}

// An ARP entry locates a MAC, but only the access switch observes the
// sender's port. Give each tested LAN its own address and attachment.
fn access(store: &Store, n: usize) -> DeviceUpdate {
    let name = format!("access{n}");
    let subnet = format!("198.18.{n}");
    let sender = format!("0200.0001.{n:02x}02");
    let router = format!("0200.0000.{n:02x}02");
    let mut config = format!(
        "hostname {name}\nip routing\nvtp mode transparent\nspanning-tree mode rapid-pvst\nvlan 10\n!\ninterface Vlan10\n ip address {subnet}.254 255.255.255.0\n no shutdown\n!\n"
    );
    let mut interfaces = String::new();
    for (id, port) in [
        (1, "GigabitEthernet1/0/1"),
        (2, "GigabitEthernet1/0/2"),
        (3, "Vlan10"),
    ] {
        if id != 3 {
            config.push_str(&format!("interface {port}\n switchport access vlan 10\n switchport mode access\n no shutdown\n!\n"));
        }
        let mac = format!("0200.0002.{n:02x}{id:02x}");
        interfaces.push_str(&format!("{port} is up, line protocol is up (connected)\n  Hardware is Gigabit Ethernet, address is {mac} (bia {mac})\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n"));
    }
    let sections = [
        ("config",config),("interfaces",interfaces),
        ("lldp",format!("------------------------------------------------\nLocal Intf: Gi1/0/1\nChassis id: {router}\nPort id: {LAN}\nSystem Name: r{n}\n\nTime remaining: 108 seconds\nSystem Capabilities: B,R\nEnabled Capabilities: B,R\nTotal entries displayed: 1\n")),
        ("rib_global",format!("Gateway of last resort is not set\n\nC        {subnet}.0/24 is directly connected, Vlan10\nL        {subnet}.254/32 is directly connected, Vlan10\n")),
        ("arp",format!("Protocol  Address          Age (min)  Hardware Addr   Type   Interface\nInternet  {subnet}.2          1   {sender}  ARPA   Vlan10\n")),
        ("spanning_tree",format!("VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    32778
             Address     0200.0002.{n:02x}00
             This bridge is the root
  Bridge ID  Priority    32778
             Address     0200.0002.{n:02x}00
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi1/0/1             Desg FWD 4         128.1    P2p
Gi1/0/2             Desg FWD 4         128.2    P2p
")),
        ("mac_table",format!("          Mac Address Table\n-------------------------------------------\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n  10    {router}    DYNAMIC     Gi1/0/1\n  10    {sender}    DYNAMIC     Gi1/0/2\n")),
    ].into_iter().map(|(key,data)|section(store,key,&data)).collect();
    DeviceUpdate {
        device: name,
        vendor: "iosxe".into(),
        collected_at: 1,
        sections,
        tables: BTreeMap::new(),
        management_address: None,
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: HaSetting::None,
    }
}

fn seed(dir: &Path) -> Store {
    let store = Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap();
    let mut cycle = store.begin(1_700_000_000_000).unwrap();
    for n in 0..=LAST {
        cycle.add(router(&store, n)).unwrap();
    }
    for n in [1, LAST] {
        cycle.add(access(&store, n)).unwrap();
    }
    cycle.prepare().unwrap().unwrap().publish().unwrap();
    store
}

fn edit(store: &Store, n: usize, change: impl FnOnce(&str) -> String) -> Layer {
    let device = format!("r{n}");
    let snap = store.latest().unwrap().unwrap();
    let blob = snap.devices[&device]
        .section("config")
        .unwrap()
        .blob
        .unwrap();
    let old = String::from_utf8(store.read_blob(&blob).unwrap()).unwrap();
    let text = change(&old);
    assert_ne!(old, text);
    Layer::Source(SourcePatch::ReplaceSection {
        device,
        section: "config".into(),
        base_blob_hash: blob.to_string(),
        text,
    })
}

fn query(n: usize, src: &str, dst: &str) -> Value {
    json!({"ingress":format!("r{n}/{LAN}"),"source.ip":src,"source.port":40000,
        "destination.ip":dst,"destination.port":443,"network.transport":"tcp","reply":true})
}

fn path(t: &Loaded, mut q: Value) -> Answer {
    q["topology"] = json!("lab");
    let a = service::run(&args::query(q.as_object().unwrap(), &[]).unwrap(), t).unwrap();
    assert_eq!(a.branch_count(), 1);
    a
}

fn delivered(t: &Loaded, n: usize, receiver: &str, device: &str) {
    let answer = path(t, query(n, &format!("198.18.{n}.2"), receiver));
    assert_eq!(
        answer.verdict(),
        Some(&Verdict::Deliver(Destination::Device(device.into())))
    );
    let reply = answer.reply_of(0).unwrap();
    assert_eq!(reply.branch_count(), 1);
    let b = reply.branches().next().unwrap();
    assert!(
        matches!(b.verdict, Verdict::Deliver(Destination::Endpoint(_))),
        "{n}: {:?} {:?}",
        b.verdict,
        b.steps.iter().map(|s| &s.reason.detail).collect::<Vec<_>>()
    );
    assert_eq!(reply.runs[b.run].return_target(b.end), ReturnTarget::Sender);
}

fn absent(t: &Loaded) {
    let a = path(t, query(LAST, "198.18.129.2", SERVICE));
    assert!(
        matches!(a.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::NoRoute),
        "{:?}",
        a.verdict()
    );
    assert!(a.replies.is_empty());
}

fn unfinished(t: &Loaded, baseline: &Loaded) {
    let request = query(LAST, "198.18.129.2", SERVICE);
    let reverse = query(LAST, SERVICE, "198.18.129.1");
    let local = query(LAST, "198.18.129.2", "198.18.129.1");
    let a = path(t, request.clone());
    let b = path(t, reverse.clone());
    assert!(a.replies.is_empty());
    assert_eq!(
        b.verdict(),
        Some(&Verdict::Deliver(Destination::Device("r129".into())))
    );
    for answer in [&a, b.reply_of(0).unwrap()] {
        let Some(Verdict::Unknown(r)) = answer.verdict() else {
            panic!("{:?}", answer.verdict())
        };
        assert_eq!(r.code, ReasonCode::RoutingBudget, "{r:?}");
        assert!(r.detail.contains("did not settle in 64 rounds"), "{r:?}");
        assert!(r.detail.contains(ROUTE), "{r:?}");
    }
    let groups = &t.control.convergence;
    assert!(
        groups
            .iter()
            .any(|g| g.state == "unknown" && g.detail.contains("did not settle in 64 rounds")),
        "{groups:?}"
    );
    assert!(!groups.iter().any(|g| g.detail.contains("a cycle of")));
    delivered(t, LAST, "198.18.129.1", "r129");
    let s: SuiteFile = serde_json::from_value(json!({
        "rsim_suite":1, "name":"chain", "assertions":[
            {"name":"forward","claim":"reachable","query":request,"expect":"unknown"},
            {"name":"reverse","claim":"reachable","query":reverse},
            {"name":"local","claim":"reachable","query":local}
        ]
    }))
    .unwrap();
    let checked = suites::run("lab", t, &s).unwrap();
    assert_eq!(checked.result, SuiteResult::Unknown);
    assert_eq!(checked.assertions[0].claim_result, ClaimResult::Unknown);
    assert_eq!(checked.assertions[1].claim_result, ClaimResult::Confirmed);
    for row in &checked.assertions[..2] {
        assert_eq!(row.result, SuiteResult::Unknown);
        assert!(
            row.evidence
                .iter()
                .any(|e| e.reason == "routing_budget" && e.subject.contains("r129/route"))
        );
    }
    assert_eq!(checked.assertions[2].result, SuiteResult::Pass);
    let delta = impact::report("lab", t, baseline, &[s], None).unwrap();
    assert_eq!(delta.candidate, Some(SuiteResult::Unknown));
    assert_eq!(delta.regression, Some(SuiteResult::Unknown));
    assert!(
        delta
            .uncertain
            .iter()
            .any(|g| g.cause == "routing_budget" && g.assertions.len() == 2)
    );
}

#[test]
fn mutual_redistribution_must_reach_a_fixed_point_before_a_service_can_approve() {
    let (root, _) = fixture_store::temporary();
    let data = root.path().join("relay");
    let folder = data.to_str().unwrap();
    let store = seed(&data);
    let base = load_for_changes(folder, None).unwrap();
    let start = edit(&store, 0, |s| {
        s.replace(
            " address-family ipv4 unicast\n !\n neighbor",
            &format!(" address-family ipv4 unicast\n{NETWORK} !\n neighbor"),
        )
    });
    absent(&base);
    delivered(&base, LAST, "198.18.129.1", "r129");

    // r1 installs the network at the initial BGP calculation. Each
    // successive transition reaches exactly one more odd router. Without
    // the final export, transition 63 reaches r127 and 64 proves equality.
    let stop = edit(&store, 128, |s| s.replace(EXPORT, ""));
    let stable = load_on(&base, folder, &[start.clone(), stop], None).unwrap();
    let page = rsim_cli::tables::show(
        "lab",
        &stable,
        "fib",
        &Selection {
            filters: [("device".into(), vec!["r127".into()])].into(),
            columns: Some(vec!["prefix".into(), "kind".into(), "next_hops".into()]),
            ..Selection::default()
        },
    )
    .unwrap();
    let row = page.rows.iter().find(|r| r[0] == ROUTE).unwrap();
    assert_eq!(row[1], "bgp");
    assert_eq!(row[2], json!(["10.0.126.1@GigabitEthernet0/0/0/0"]));
    absent(&stable);
    delivered(&stable, 1, SERVICE, "r0");

    // With the final export, transition 64 still changes r129. The
    // configured limit cannot prove equality without transition 65.
    let full = load_store_at(folder, None, std::slice::from_ref(&start)).unwrap();
    let held = load_on(&base, folder, std::slice::from_ref(&start), None).unwrap();
    for candidate in [&held, &full] {
        unfinished(candidate, &stable);
    }
    // A real cycle uses a different mechanism: let r2 send its imported
    // route back over iBGP. The empty AS path beats r1's eBGP path, so
    // r1 withdraws the external that supplied r2. Stop the rest of the
    // chain at r4 so a withdrawn route cannot reach the far end.
    let feedback = |n| {
        edit(&store, n, |s| {
            let next = if n == 1 { "10.0.1.2" } else { "10.0.1.1" };
            let extra = format!(
                " neighbor {next}\n  remote-as 64513\n  address-family ipv4 unicast\n   next-hop-self\n  !\n !\n"
            );
            s.replace("!\nend\n", &format!("{extra}!\nend\n"))
        })
    };
    let break_chain = edit(&store, 4, |s| s.replace(EXPORT, ""));
    let repeated = load_on(
        &base,
        folder,
        &[start, feedback(1), feedback(2), break_chain],
        None,
    )
    .unwrap();
    assert!(
        repeated
            .control
            .convergence
            .iter()
            .any(|g| g.detail.contains("a cycle of")),
        "{:?}",
        repeated.control.convergence
    );
    let cycle = path(&repeated, query(1, "198.18.1.2", SERVICE));
    assert!(
        matches!(cycle.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::RoutingCycle),
        "{:?}",
        cycle.verdict()
    );
    absent(&repeated);
    absent(&base);
    delivered(&base, LAST, "198.18.129.1", "r129");
}
