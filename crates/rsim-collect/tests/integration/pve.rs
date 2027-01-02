//! The Proxmox VE source on a fake API: the order of the reads, the kept
//! keys of the guest config, the gaps, the dependent reads and the change
//! hashes of 2 cycles.

use std::sync::Arc;
use std::time::Duration;

use rsim_collect::fake::FakeTransport;
use rsim_collect::pve::{BASE, PveSource};
use rsim_collect::*;
use rsim_store::Store;
use serde_json::{Value, json};

use crate::keys;

/// 2026-11-30 08:00:00 UTC.
const T0: u64 = 1_796_025_600_000;
const ID: &str = "pve-lab";

fn device() -> Device {
    Device {
        id: ID.into(),
        vendor: Vendor::Pve,
        address: "https://192.0.2.20:8006".into(),
        credential: ID.into(),
        site: None,
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    }
}

fn data(v: Value) -> Vec<u8> {
    json!({ "data": v }).to_string().into_bytes()
}

fn ok(t: &FakeTransport, path: &str, v: Value) {
    t.reply(ID, &format!("{BASE}{path}"), Ok(data(v)));
}

fn status(t: &FakeTransport, path: &str, code: u16, text: &str) {
    t.reply_status(ID, &format!("{BASE}{path}"), code, text);
}

/// One node `pve1` with a VM 101 that runs its agent and has the firewall
/// on, a VM 102 that runs with no agent answer, a stopped VM 103 and a
/// running container 201.
fn api(t: &FakeTransport, cpu: f64) {
    ok(
        t,
        "/version",
        json!({"version": "9.2.21", "release": "9.2", "repoid": "0"}),
    );
    ok(
        t,
        "/cluster/status",
        json!([{"type": "node", "id": "node/pve1", "name": "pve1", "ip": "192.0.2.21",
                "nodeid": 0, "local": 1, "online": 1, "level": "c"}]),
    );
    ok(
        t,
        "/cluster/resources",
        json!([
            {"type": "qemu", "id": "qemu/103", "vmid": 103, "node": "pve1", "status": "stopped",
             "name": "vm3", "template": 0, "cpu": 0, "uptime": 0},
            {"type": "lxc", "id": "lxc/201", "vmid": 201, "node": "pve1", "status": "running",
             "name": "ct1", "template": 0, "cpu": cpu, "netin": 100},
            {"type": "qemu", "id": "qemu/101", "vmid": 101, "node": "pve1", "status": "running",
             "name": "vm1", "template": 0, "cpu": cpu, "uptime": 50},
            {"type": "qemu", "id": "qemu/102", "vmid": 102, "node": "pve1", "status": "running",
             "name": "vm2", "template": 0, "cpu": cpu},
            {"type": "node", "id": "node/pve1", "node": "pve1", "status": "online", "cpu": cpu},
            {"type": "network", "id": "network/pve1/zone/localnetwork", "node": "pve1",
             "network": "localnetwork", "network-type": "zone", "status": "ok"},
        ]),
    );
    ok(
        t,
        "/nodes/pve1/network",
        json!([
            {"iface": "vmbr0", "type": "bridge", "bridge_ports": "nic0", "cidr": "192.0.2.20/24",
             "gateway": "192.0.2.1", "active": 1},
            {"iface": "nic0", "type": "eth", "active": 1},
        ]),
    );
    ok(
        t,
        "/nodes/pve1/qemu/101/config",
        json!({"name": "vm1", "agent": "enabled=1,type=virtio",
               "net0": "virtio=00:00:5E:00:53:01,bridge=vmbr0,firewall=1",
               "ipconfig0": "ip=dhcp", "cipassword": "fake-hash", "sshkeys": "fake-key",
               "description": "fake", "smbios1": "uuid=fake", "digest": "0"}),
    );
    ok(
        t,
        "/nodes/pve1/qemu/102/config",
        json!({"name": "vm2", "agent": "1",
               "net0": "virtio=00:00:5E:00:53:02,bridge=vmbr0",
               "net1": "virtio=00:00:5E:00:53:03,bridge=vmbr0,tag=105,link_down=1"}),
    );
    ok(
        t,
        "/nodes/pve1/qemu/103/config",
        json!({"name": "vm3", "agent": "1", "net0": "virtio=00:00:5E:00:53:04,bridge=vmbr0"}),
    );
    ok(
        t,
        "/nodes/pve1/lxc/201/config",
        json!({"hostname": "ct1", "net0": "name=eth0,bridge=vmbr0,hwaddr=00:00:5E:00:53:05,ip=dhcp,type=veth",
               "rootfs": "local-lvm:vm-201-disk-0"}),
    );
    ok(
        t,
        "/nodes/pve1/qemu/101/agent/network-get-interfaces",
        json!({"result": [
            {"name": "lo", "hardware-address": "00:00:00:00:00:00",
             "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4", "prefix": 8}],
             "statistics": {"rx-bytes": cpu}},
            {"name": "ens18", "hardware-address": "00:00:5e:00:53:01",
             "ip-addresses": [{"ip-address": "192.0.2.101", "ip-address-type": "ipv4", "prefix": 24}],
             "statistics": {"rx-bytes": cpu}},
        ]}),
    );
    status(
        t,
        "/nodes/pve1/qemu/102/agent/network-get-interfaces",
        500,
        r#"{"data":null,"message":"QEMU guest agent is not running\n"}"#,
    );
    ok(
        t,
        "/nodes/pve1/lxc/201/interfaces",
        json!([{"name": "eth0", "hwaddr": "00:00:5e:00:53:05", "inet": "192.0.2.201/24",
                "ip-addresses": [{"ip-address": "192.0.2.201", "ip-address-type": "inet", "prefix": "24"}]}]),
    );
    let empty = |p: &str| {
        if p == "options" {
            json!({"digest": "0"})
        } else {
            json!([])
        }
    };
    for p in ["options", "rules", "ipset", "aliases", "groups"] {
        ok(t, &format!("/cluster/firewall/{p}"), empty(p));
    }
    for p in ["options", "rules"] {
        ok(t, &format!("/nodes/pve1/firewall/{p}"), empty(p));
    }
    ok(
        t,
        "/nodes/pve1/qemu/101/firewall/options",
        json!({"enable": 1, "digest": "0"}),
    );
    ok(
        t,
        "/nodes/pve1/qemu/101/firewall/rules",
        json!([{"pos": 0, "type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "enable": 1}]),
    );
    ok(t, "/nodes/pve1/qemu/101/firewall/ipset", json!([]));
    ok(t, "/nodes/pve1/qemu/101/firewall/aliases", json!([]));
    for p in ["zones", "controllers", "vnets"] {
        ok(t, &format!("/cluster/sdn/{p}"), json!([]));
    }
}

fn source(t: &Arc<FakeTransport>) -> PveSource {
    PveSource::new(t.clone())
}

async fn fetch(src: &PveSource) -> Vec<RawSection> {
    src.fetch(&device(), Timeouts::from(Duration::from_secs(60)))
        .await
}

fn by_name<'a>(sections: &'a [RawSection], name: &str) -> &'a Result<Vec<u8>, TransportError> {
    &sections
        .iter()
        .find(|s| s.spec.name == name)
        .unwrap()
        .result
}

fn json_of(r: &Result<Vec<u8>, TransportError>) -> Value {
    serde_json::from_slice(r.as_ref().unwrap()).unwrap()
}

#[tokio::test]
async fn the_api_sections_read_the_nodes_the_guests_and_the_firewall() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    api(&t, 0.1);
    let s = fetch(&source(&t)).await;
    let names: Vec<&str> = s.iter().map(|s| s.spec.name).collect();
    assert_eq!(
        names,
        [
            "version",
            "cluster_status",
            "resources",
            "network",
            "guest_config",
            "guest_interfaces",
            "firewall",
            "sdn"
        ]
    );
    for x in &s {
        assert!(x.result.is_ok(), "{}: {:?}", x.spec.name, x.result);
    }
    for (device, command) in t.log() {
        assert_eq!(device, ID);
        assert!(command.starts_with(BASE), "{command}");
    }
    let resources = json_of(by_name(&s, "resources"));
    let ids: Vec<&str> = resources
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "lxc/201",
            "network/pve1/zone/localnetwork",
            "node/pve1",
            "qemu/101",
            "qemu/102",
            "qemu/103"
        ]
    );
    let network = json_of(by_name(&s, "network"));
    assert_eq!(network["pve1"][0]["iface"], "nic0");
    assert_eq!(network["pve1"][1]["iface"], "vmbr0");

    let config = json_of(by_name(&s, "guest_config"));
    assert_eq!(
        config["101"],
        json!({"type": "qemu", "node": "pve1", "config": {
            "name": "vm1",
            "agent": "enabled=1,type=virtio",
            "net0": "virtio=00:00:5E:00:53:01,bridge=vmbr0,firewall=1",
            "ipconfig0": "ip=dhcp",
        }})
    );
    assert_eq!(config["201"]["type"], "lxc");
    assert_eq!(config["201"]["config"]["hostname"], "ct1");
    assert!(config["201"]["config"].get("rootfs").is_none());
    let bytes = String::from_utf8(by_name(&s, "guest_config").clone().unwrap()).unwrap();
    for removed in ["fake-hash", "fake-key", "uuid=fake"] {
        assert!(
            !bytes.contains(removed),
            "a removed value is in the section"
        );
    }

    let interfaces = json_of(by_name(&s, "guest_interfaces"));
    let keys: Vec<&String> = interfaces.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["101", "102", "201"],
        "the stopped VM 103 has no read"
    );
    assert_eq!(interfaces["101"][0]["name"], "ens18");
    assert!(interfaces["101"][0].get("statistics").is_none());
    assert_eq!(
        interfaces["102"],
        json!({"gap": "HTTP 500: QEMU guest agent is not running"})
    );
    assert_eq!(interfaces["201"][0]["inet"], "192.0.2.201/24");

    let firewall = json_of(by_name(&s, "firewall"));
    let guests: Vec<&String> = firewall["guests"].as_object().unwrap().keys().collect();
    assert_eq!(guests, ["101"], "only VM 101 has firewall=1");
    assert_eq!(firewall["guests"]["101"]["rules"][0]["dport"], "22");
    assert_eq!(firewall["nodes"]["pve1"]["rules"], json!([]));
    assert_eq!(firewall["cluster"]["options"], json!({"digest": "0"}));
    assert_eq!(firewall["cluster"]["group_rules"], json!({}));

    let sdn = json_of(by_name(&s, "sdn"));
    assert_eq!(
        sdn,
        json!({"zones": [], "controllers": [], "vnets": [], "subnets": {}})
    );
}

#[tokio::test]
async fn a_failed_resources_read_is_not_followed_by_the_guest_reads() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    api(&t, 0.1);
    status(&t, "/cluster/resources", 403, "Permission check failed");
    let s = fetch(&source(&t)).await;
    let TransportError::Command(e) = by_name(&s, "resources").clone().unwrap_err() else {
        panic!("a 403 of resources fails the section");
    };
    assert!(e.contains("HTTP 403: Permission check failed"), "{e}");
    for name in ["guest_config", "guest_interfaces", "firewall"] {
        let TransportError::Command(e) = by_name(&s, name).clone().unwrap_err() else {
            panic!("{name} is not sent");
        };
        assert!(e.starts_with("not sent"), "{name}: {e}");
    }
    assert!(by_name(&s, "network").is_ok());
    assert!(
        !t.log().iter().any(|(_, c)| c.contains("/config")),
        "no guest config is read"
    );
}

#[tokio::test]
async fn a_connect_error_fails_each_section_and_sends_nothing_more() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let s = fetch(&source(&t)).await;
    assert!(
        s.iter()
            .all(|x| matches!(x.result, Err(TransportError::Connect(_))))
    );
    assert_eq!(
        s.iter().map(|x| x.spec.name).collect::<Vec<_>>(),
        [
            "version",
            "cluster_status",
            "resources",
            "network",
            "guest_config",
            "guest_interfaces",
            "firewall",
            "sdn"
        ]
    );
    assert_eq!(t.log(), [(ID.to_string(), format!("{BASE}/version"))]);
}

#[tokio::test]
async fn a_401_fails_the_section_as_not_authorized() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    api(&t, 0.1);
    status(&t, "/nodes/pve1/qemu/101/config", 401, "");
    let s = fetch(&source(&t)).await;
    let TransportError::Command(e) = by_name(&s, "guest_config").clone().unwrap_err() else {
        panic!("a 401 fails the section");
    };
    assert!(e.ends_with("not authorized"), "{e}");
}

#[tokio::test(start_paused = true)]
async fn a_cycle_with_only_changed_counters_writes_no_snapshot() {
    let minute = Duration::from_secs(60);
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TokioClock::new(T0));
    let store = Store::open(dir.path(), keys::keys()).unwrap();
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    api(&t, 0.1);
    let mut c = Collector::new(
        store,
        Box::new(vec![device()]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        clock.clone(),
    )
    .unwrap()
    .with_source(Arc::new(source(&t)));
    let r = c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty(), "{r:?}");
    assert!(r.snapshot.is_some());

    tokio::time::advance(minute).await;
    api(&t, 0.7);
    let r = c.run_cycle().await.unwrap();
    assert!(r.failed.is_empty(), "{r:?}");
    assert_eq!(r.snapshot, None);

    tokio::time::advance(minute).await;
    ok(
        &t,
        "/nodes/pve1/qemu/102/config",
        json!({"name": "vm2", "agent": "1", "net0": "virtio=00:00:5E:00:53:02,bridge=vmbr1"}),
    );
    let r = c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some(), "{r:?}");
}

pub(super) fn cluster(t: &Arc<FakeTransport>) -> (Device, Arc<dyn Source>) {
    api(t, 0.1);
    (device(), Arc::new(source(t)))
}

#[tokio::test(start_paused = true)]
async fn malformed_cluster_lists_do_not_clear_guest_or_node_evidence() {
    for (path, section, dependent, unaffected) in [
        ("/cluster/resources", "resources", "guest_config", "network"),
        (
            "/cluster/status",
            "cluster_status",
            "network",
            "guest_config",
        ),
    ] {
        let t = Arc::new(FakeTransport::new(Duration::ZERO));
        let mut run = crate::refresh::Refresh::new(device(), Arc::new(source(&t)));
        api(&t, 0.1);
        run.cycle().await;
        let (_, rows) = run.current(section);
        let (child, _) = run.current(dependent);
        let (control, _) = run.current(unaffected);
        assert!(!rows.as_array().unwrap().is_empty());
        let missing = if section == "resources" {
            json!([{"type":"qemu","node":"pve1"}])
        } else {
            json!([{"type":"node","id":"node/pve1"}])
        };
        for malformed in [
            json!({"items":[]}),
            Value::Null,
            json!([null]),
            json!([{}]),
            missing,
        ] {
            let (initial, _) = run.current(section);
            let (previous_child, _) = run.current(dependent);
            t.clear_log();
            ok(&t, path, malformed);
            run.cycle().await;
            assert!(t.log().contains(&(ID.into(), format!("{BASE}{path}"))));
            run.retained(&initial);
            run.retained(&previous_child);
            assert_eq!(run.current(unaffected).0.blob, control.blob);
            let skipped = if section == "resources" {
                "/qemu/101/config"
            } else {
                "/pve1/network"
            };
            assert!(!t.log().iter().any(|(_, c)| c.ends_with(skipped)));
            api(&t, 0.1);
            run.cycle().await;
            let (restored, values) = run.current(section);
            assert_eq!(values, rows);
            assert!(restored.collected_at > initial.collected_at);
            assert_eq!(run.current(dependent).0.blob, child.blob);
        }
        t.clear_log();
        ok(&t, path, json!([]));
        run.cycle().await;
        assert_eq!(run.current(section).1, json!([]));
        assert_ne!(run.current(dependent).0.blob, child.blob);
        assert_eq!(run.current(unaffected).0.blob, control.blob);
    }
}
