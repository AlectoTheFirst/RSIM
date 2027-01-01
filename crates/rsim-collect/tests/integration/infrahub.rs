//! The Infrahub source on a fake instance: the schema of `infrahub-demo` with
//! pages, the change of optional fields, a new device node, the schema of
//! `infrahub-library`, the schema-drift errors, and the token header and the
//! GraphQL errors.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rsim_collect::fake::FakeTransport;
use rsim_collect::infrahub::query::{Leaf, page_body};
use rsim_collect::infrahub::{self, InfrahubSource, Instance, SECTIONS};
use rsim_collect::*;
use serde_json::{Value, json};

const ID: &str = "infrahub-lab";
/// The API token of the tests.
const TOKEN: &str = "test-token";

fn device() -> Device {
    Device {
        id: ID.into(),
        vendor: Vendor::Infrahub,
        address: "https://192.0.2.30".into(),
        credential: ID.into(),
        site: None,
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    }
}

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/infrahub/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn demo_schema() -> Value {
    fixture("demo-schema.json")
}

fn demo_data() -> Vec<Value> {
    fixture("demo-data.json").as_array().unwrap().clone()
}

fn record<'a>(db: &'a [Value], id: &str) -> Option<&'a Value> {
    db.iter().find(|r| r["id"] == id)
}

fn peer(db: &[Value], id: &str) -> Value {
    let kind = record(db, id).map_or(Value::Null, |r| r["__typename"].clone());
    json!({"id": id, "__typename": kind})
}

/// The answer of a field of a record, as Infrahub gives it.
fn render(db: &[Value], rec: &Value, path: &[String], leaf: Leaf) -> Value {
    let v = rec.get(&path[0]);
    if path.len() > 1 {
        return match v.and_then(Value::as_str).and_then(|id| record(db, id)) {
            Some(p) => json!({"node": {path[1].clone(): render(db, p, &path[1..], leaf)}}),
            None => json!({"node": null}),
        };
    }
    match leaf {
        Leaf::Value => json!({"value": v.cloned().unwrap_or(Value::Null)}),
        Leaf::Peer => match v.and_then(Value::as_str) {
            Some(id) => json!({"node": peer(db, id)}),
            None => json!({"node": null}),
        },
        Leaf::Peers => {
            let edges: Vec<Value> = v
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|v| match v.as_str() {
                    Some(id) => json!({"node": peer(db, id)}),
                    None => json!({"node": v}),
                })
                .collect();
            json!({ "edges": edges })
        }
    }
}

fn graphql(branch: &str, body: &Value) -> String {
    format!("POST {} {body}", infrahub::graphql_path(branch))
}

/// Serves the schema and the pages of each target of the plan of the
/// schema from the records `db`. The plan must exist.
fn serve(t: &FakeTransport, schema: &Value, db: &[Value], instance: &Instance) {
    let branch = &instance.branch;
    t.reply(
        ID,
        &infrahub::schema_path(branch),
        Ok(schema.to_string().into_bytes()),
    );
    let Ok(plan) = infrahub::plan(schema, &instance.schema_profile, branch) else {
        return;
    };
    let size = instance.page_size as usize;
    for target in &plan.targets {
        let nodes: Vec<Value> = db
            .iter()
            .filter(|r| target.nodes.iter().any(|n| r["__typename"] == n.as_str()))
            .map(|r| {
                let kind = r["__typename"].as_str().unwrap();
                let mut node = json!({"id": r["id"], "__typename": kind});
                for f in target.fields.get(kind).into_iter().flatten() {
                    node[f.alias(kind)] = render(db, r, &f.path, f.leaf);
                }
                node
            })
            .collect();
        let mut offset = 0;
        loop {
            let page: Vec<Value> = nodes
                .iter()
                .skip(offset)
                .take(size)
                .map(|n| json!({ "node": n }))
                .collect();
            let answer =
                json!({"data": {target.root.clone(): {"count": nodes.len(), "edges": page}}});
            let body = page_body(&target.query, offset as u64, instance.page_size);
            t.reply(
                ID,
                &graphql(branch, &body),
                Ok(answer.to_string().into_bytes()),
            );
            offset += size;
            if offset >= nodes.len() {
                break;
            }
        }
    }
}

fn instance(profile: &str) -> Instance {
    Instance {
        schema_profile: profile.into(),
        page_size: 2,
        ..Instance::default()
    }
}

async fn fetch(t: &Arc<FakeTransport>, instance: Instance) -> Vec<RawSection> {
    let https: Arc<dyn Https> = t.clone();
    let source = InfrahubSource::new(https).with_instance(ID, instance);
    source
        .fetch(&device(), Timeouts::from(Duration::from_secs(60)))
        .await
}

/// The bytes of each section. Each section must be read.
fn bytes(raw: &[RawSection]) -> BTreeMap<&'static str, Vec<u8>> {
    raw.iter()
        .map(|s| (s.spec.name, s.result.clone().unwrap()))
        .collect()
}

fn parsed(raw: &[RawSection]) -> BTreeMap<&'static str, Value> {
    bytes(raw)
        .into_iter()
        .map(|(k, b)| (k, serde_json::from_slice(&b).unwrap()))
        .collect()
}

/// The error of each section. Each section must fail with one error.
fn error(raw: &[RawSection]) -> String {
    let errors: BTreeSet<String> = raw
        .iter()
        .map(|s| s.result.clone().unwrap_err().to_string())
        .collect();
    assert_eq!(raw.len(), SECTIONS.len());
    assert_eq!(errors.len(), 1, "{errors:?}");
    errors.into_iter().next().unwrap()
}

fn item<'a>(list: &'a Value, id: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == id)
        .unwrap_or_else(|| panic!("no item {id}"))
}

fn ids(list: &Value) -> Vec<&str> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect()
}

fn node_mut<'a>(schema: &'a mut Value, kind: &str) -> &'a mut Value {
    let Value::Object(map) = schema else {
        panic!("the schema is not an object")
    };
    let mut lists = map
        .iter_mut()
        .filter(|(k, _)| *k == "nodes" || *k == "generics")
        .map(|(_, v)| v);
    let (a, b) = (lists.next().unwrap(), lists.next().unwrap());
    a.as_array_mut()
        .unwrap()
        .iter_mut()
        .chain(b.as_array_mut().unwrap().iter_mut())
        .find(|n| n["kind"] == kind)
        .unwrap()
}

fn drop_attribute(schema: &mut Value, kind: &str, name: &str) {
    node_mut(schema, kind)["attributes"]
        .as_array_mut()
        .unwrap()
        .retain(|a| a["name"] != name);
}

fn drop_kinds(schema: &mut Value, kinds: &[&str]) {
    for list in ["nodes", "generics"] {
        schema[list]
            .as_array_mut()
            .unwrap()
            .retain(|n| !kinds.iter().any(|k| n["kind"] == *k));
    }
    for g in schema["generics"].as_array_mut().unwrap() {
        g["used_by"]
            .as_array_mut()
            .unwrap()
            .retain(|n| !kinds.iter().any(|k| n == k));
    }
}

fn kind(name: &str, inherit: &[&str], attributes: &[&str], rels: Value) -> Value {
    let attributes: Vec<Value> = attributes.iter().map(|a| json!({"name": a})).collect();
    json!({"kind": name, "inherit_from": inherit, "attributes": attributes, "relationships": rels})
}

fn rel(name: &str, peer: &str) -> Value {
    json!({"name": name, "peer": peer, "cardinality": "one"})
}

#[tokio::test]
async fn a_malformed_third_endpoint_survives_normalization() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let inst = instance("auto");
    let mut db = demo_data();
    let cable = db.iter_mut().find(|v| v["id"] == "cb-1").unwrap();
    cable["endpoints"]
        .as_array_mut()
        .unwrap()
        .push(json!({"__typename": "DcimPhysicalInterface"}));
    serve(&t, &demo_schema(), &db, &inst);
    let sections = parsed(&fetch(&t, inst).await);
    let cables = &sections["cables"];
    let ends = &item(cables, "cb-1")["endpoints"];
    assert_eq!(ends.as_array().unwrap().len(), 3);
    assert!(ends[0].is_null());
    assert_eq!(ends[1]["id"], "fp-1");
    assert_eq!(ends[2]["id"], "i-l1-e1");
    assert_eq!(
        item(cables, "cb-2")["endpoints"].as_array().unwrap().len(),
        2
    );
}

#[tokio::test]
async fn the_demo_schema_gives_the_5_sections_in_pages_with_the_same_bytes_in_each_order() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let inst = instance("auto");
    serve(&t, &demo_schema(), &demo_data(), &inst);
    let first = fetch(&t, inst.clone()).await;
    let log = t.log();
    assert_eq!(
        log[0],
        (ID.to_string(), "/api/schema?branch=main".to_string())
    );
    assert!(
        log[1..]
            .iter()
            .all(|(_, c)| c.starts_with("POST /graphql/main "))
    );
    assert!(log.len() > 8, "the reads use pages of 2 nodes");

    let mut reversed = demo_data();
    reversed.reverse();
    let t2 = Arc::new(FakeTransport::new(Duration::ZERO));
    serve(&t2, &demo_schema(), &reversed, &inst);
    let second = fetch(&t2, inst).await;
    assert_eq!(bytes(&first), bytes(&second));

    let s = parsed(&first);
    assert_eq!(
        s.keys().copied().collect::<Vec<_>>(),
        ["cables", "devices", "locations", "meta", "patch_panels"]
    );
    let meta = &s["meta"];
    assert_eq!(meta["profile"], "infrahub-demo");
    assert_eq!(meta["branch"], "main");
    assert_eq!(meta["schema_hash"], "b2f1c0de");
    assert_eq!(meta["schema_warnings"], json!([]));
    assert_eq!(
        meta["capabilities"],
        json!({"locations": true, "patch_panels": true, "cables": true,
               "rack_geometry": true, "provider_handoffs": true})
    );

    let locations = &s["locations"];
    assert_eq!(
        ids(locations),
        [
            "c-pl", "f-fra1", "f-ktw1", "m-ktw", "r-emea", "rk-1", "rk-2", "s-1"
        ]
    );
    assert_eq!(item(locations, "f-ktw1")["role"], "site");
    assert_eq!(item(locations, "f-ktw1")["parent_id"], "m-ktw");
    assert_eq!(item(locations, "c-pl")["timezone"], "Europe/Warsaw");
    assert_eq!(item(locations, "s-1")["racks_per_row"], 5);
    assert_eq!(item(locations, "rk-1")["role"], "rack");
    assert_eq!(item(locations, "rk-1")["height_u"], 42);

    let devices = &s["devices"];
    assert_eq!(
        ids(devices),
        ["ctl-1", "d-leaf1", "d-leaf2", "pc-1", "v-fw1"]
    );
    let leaf = item(devices, "d-leaf1");
    assert_eq!(leaf["position_u"], 40);
    assert_eq!(leaf["rack_id"], "rk-1");
    assert_eq!(leaf["serial"], "FDO0001");
    assert_eq!(leaf["primary_address"], "192.0.2.11/32");
    assert_eq!(leaf["platform"], "cisco_nxos");
    assert_eq!(
        leaf["device_type"],
        json!({"name": "N9K-C93180YC-FX", "height_u": 1, "full_depth": true})
    );
    assert_eq!(
        ids(&leaf["interfaces"]),
        ["i-l1-con", "i-l1-e1", "i-l1-e2", "i-l1-po1"]
    );
    assert_eq!(
        item(&leaf["interfaces"], "i-l1-e1")["lag_name"],
        "port-channel1"
    );
    assert_eq!(
        leaf["lags"],
        json!([{"id": "i-l1-po1", "name": "port-channel1", "lag_id": 1, "lacp_mode": "active",
                "member_names": ["Ethernet1/1", "Ethernet1/2"]}])
    );
    assert_eq!(
        item(devices, "ctl-1")["source_kind"],
        "ManagedControllerPhysical"
    );
    assert_eq!(item(devices, "ctl-1")["rack_face"], "rear");
    assert_eq!(item(devices, "v-fw1")["hosting_device_id"], "d-leaf1");
    assert_eq!(item(devices, "pc-1")["is_provider_port"], true);
    assert_eq!(item(devices, "pc-1")["external_id"], "EQX-PORT-1");

    let panel = item(&s["patch_panels"], "pp-1");
    assert_eq!(panel["rack_id"], "rk-1");
    assert_eq!(panel["position_u"], 42);
    assert_eq!(panel["front_ports"][0]["rear_port_id"], "rp-1");
    assert_eq!(ids(&panel["rear_ports"]), ["rp-1"]);

    let cables = &s["cables"];
    assert_eq!(ids(cables), ["cb-1", "cb-2", "cb-3"]);
    assert_eq!(
        item(cables, "cb-1")["endpoints"],
        json!([
            {"role": "panel_front", "source_kind": "DcimFrontPatchPanelPort", "id": "fp-1",
             "panel_id": "pp-1", "port_id": "ktw-1-s-1-r-1-1:PP1:F1"},
            {"role": "interface", "source_kind": "DcimPhysicalInterface", "id": "i-l1-e1",
             "device_id": "d-leaf1", "interface_name": "Ethernet1/1"},
        ])
    );
    assert_eq!(item(cables, "cb-1")["length_cm"], 300);
}

#[tokio::test]
async fn a_schema_with_no_optional_fields_and_no_patch_panels_is_read() {
    let mut schema = demo_schema();
    drop_attribute(&mut schema, "LocationCountry", "timezone");
    drop_attribute(&mut schema, "DcimCable", "length_cm");
    drop_attribute(&mut schema, "DcimPhysicalDevice", "rack_face");
    drop_attribute(&mut schema, "ManagedControllerPhysical", "rack_face");
    drop_kinds(
        &mut schema,
        &[
            "DcimPatchPanel",
            "DcimFrontPatchPanelPort",
            "DcimRearPatchPanelPort",
        ],
    );
    let mut db = demo_data();
    db.retain(|r| !["pp-1", "fp-1", "rp-1", "cb-1", "cb-2"].contains(&r["id"].as_str().unwrap()));
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let inst = instance("auto");
    serve(&t, &schema, &db, &inst);
    let s = parsed(&fetch(&t, inst).await);

    for (_, command) in t.log() {
        for field in ["timezone", "length_cm", "rack_face", "PatchPanel"] {
            assert!(!command.contains(field), "{field} in {command}");
        }
    }
    let meta = &s["meta"];
    assert_eq!(meta["capabilities"]["patch_panels"], false);
    assert_eq!(meta["capabilities"]["cables"], true);
    assert_eq!(meta["schema_warnings"], json!([]));
    assert_eq!(s["patch_panels"], json!([]));
    assert_eq!(item(&s["locations"], "c-pl")["timezone"], Value::Null);
    assert_eq!(item(&s["cables"], "cb-3")["length_cm"], Value::Null);
    assert_eq!(item(&s["devices"], "d-leaf1")["rack_face"], Value::Null);
    assert_eq!(item(&s["devices"], "d-leaf1")["position_u"], 40);
}

#[tokio::test]
async fn a_new_node_of_the_device_generic_is_read_with_no_change_of_the_source() {
    let mut schema = demo_schema();
    schema["nodes"].as_array_mut().unwrap().push(kind(
        "CustomPhysicalFirewall",
        &["DcimDevice"],
        &["name", "serial", "position", "rack_face"],
        json!([rel("rack", "LocationRack")]),
    ));
    let mut db = demo_data();
    db.push(
        json!({"__typename": "CustomPhysicalFirewall", "id": "fw-9", "name": "fw-09",
                   "serial": "FW0009", "position": 30, "rack_face": "front", "rack": "rk-2"}),
    );
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let inst = instance("auto");
    serve(&t, &schema, &db, &inst);
    let s = parsed(&fetch(&t, inst).await);

    let plan = infrahub::plan(&schema, "auto", "main").unwrap();
    let devices = plan.target("devices").unwrap();
    assert!(devices.query.contains("... on CustomPhysicalFirewall {"));
    let fw = item(&s["devices"], "fw-9");
    assert_eq!(fw["source_kind"], "CustomPhysicalFirewall");
    assert_eq!(fw["name"], "fw-09");
    assert_eq!(fw["position_u"], 30);
    assert_eq!(fw["rack_id"], "rk-2");
    assert_eq!(fw["is_provider_port"], false);
}

fn library_schema() -> Value {
    json!({
        "main": "11b7a2e0",
        "generics": [
            {"kind": "LocationGeneric", "attributes": [{"name": "name"}, {"name": "shortname"}],
             "relationships": [],
             "used_by": ["LocationCountry", "LocationRack", "LocationRoom", "LocationSite"]},
            {"kind": "InfraInterface", "attributes": [{"name": "name"}, {"name": "status"}, {"name": "role"}],
             "relationships": [rel("device", "InfraDevice")], "used_by": ["InfraInterfaceL3"]},
            {"kind": "InfraEndpoint", "attributes": [],
             "relationships": [rel("connected_endpoint", "InfraEndpoint")],
             "used_by": ["InfraInterfaceL3"]},
        ],
        "nodes": [
            kind("LocationCountry", &["LocationGeneric"], &["name", "shortname", "timezone"], json!([])),
            kind("LocationSite", &["LocationGeneric"], &["name", "shortname"],
                 json!([rel("parent", "LocationCountry")])),
            kind("LocationRoom", &["LocationGeneric"], &["name", "shortname"],
                 json!([rel("parent", "LocationSite")])),
            kind("LocationRack", &["LocationGeneric"], &["name", "shortname", "height"],
                 json!([rel("parent", "LocationRoom")])),
            kind("InfraDevice", &[], &["name", "role", "status", "serial_number", "rack_unit"],
                 json!([rel("rack", "LocationRack")])),
            kind("InfraInterfaceL3", &["InfraInterface", "InfraEndpoint"], &["name", "status", "role"],
                 json!([rel("device", "InfraDevice"), rel("connected_endpoint", "InfraEndpoint")])),
        ],
    })
}

fn library_data() -> Vec<Value> {
    json!([
        {"__typename": "LocationCountry", "id": "l-de", "name": "Germany", "shortname": "de"},
        {"__typename": "LocationSite", "id": "l-fra1", "name": "FRA-1", "shortname": "fra-1", "parent": "l-de"},
        {"__typename": "LocationRoom", "id": "l-room1", "name": "FRA-1-R1", "shortname": "fra-1-r1", "parent": "l-fra1"},
        {"__typename": "LocationRack", "id": "l-rack1", "name": "FRA-1-R1-RK1", "shortname": "fra-1-r1-rk1",
         "height": 47, "parent": "l-room1"},
        {"__typename": "InfraDevice", "id": "dev-a", "name": "edge-a", "role": "edge", "status": "active",
         "serial_number": "SN-A", "rack_unit": 10, "rack": "l-rack1"},
        {"__typename": "InfraDevice", "id": "dev-b", "name": "edge-b", "role": "edge", "status": "active",
         "serial_number": "SN-B", "rack_unit": 12, "rack": "l-rack1"},
        {"__typename": "InfraInterfaceL3", "id": "if-b1", "name": "eth1", "status": "active",
         "device": "dev-b", "connected_endpoint": "if-a1"},
        {"__typename": "InfraInterfaceL3", "id": "if-a1", "name": "eth1", "status": "active",
         "device": "dev-a", "connected_endpoint": "if-b1"},
    ])
    .as_array()
    .unwrap()
    .clone()
}

/// The keys of the items of each section, and the keys of `meta`.
fn shape(s: &BTreeMap<&'static str, Value>) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for (name, v) in s {
        let keys = match v {
            Value::Object(m) => m.keys().cloned().collect(),
            Value::Array(a) => a
                .iter()
                .flat_map(|x| x.as_object().unwrap().keys().cloned())
                .collect(),
            _ => BTreeSet::new(),
        };
        out.insert(name.to_string(), keys);
    }
    out
}

#[tokio::test]
async fn the_library_schema_gives_the_same_5_sections() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let inst = instance("auto");
    serve(&t, &library_schema(), &library_data(), &inst);
    let s = parsed(&fetch(&t, inst.clone()).await);

    let t2 = Arc::new(FakeTransport::new(Duration::ZERO));
    serve(&t2, &demo_schema(), &demo_data(), &inst);
    let demo = parsed(&fetch(&t2, inst).await);
    let (lib_shape, demo_shape) = (shape(&s), shape(&demo));
    for name in ["meta", "locations", "devices", "cables"] {
        assert_eq!(lib_shape[name], demo_shape[name], "{name}");
    }
    assert_eq!(s["patch_panels"], json!([]));

    assert_eq!(s["meta"]["profile"], "infrahub-library");
    assert_eq!(s["meta"]["capabilities"]["patch_panels"], false);
    assert_eq!(s["meta"]["capabilities"]["cables"], true);
    assert_eq!(item(&s["locations"], "l-fra1")["role"], "site");
    assert_eq!(item(&s["locations"], "l-rack1")["parent_id"], "l-room1");
    let a = item(&s["devices"], "dev-a");
    assert_eq!(a["serial"], "SN-A");
    assert_eq!(a["position_u"], 10);
    assert_eq!(a["rack_id"], "l-rack1");
    assert_eq!(ids(&a["interfaces"]), ["if-a1"]);
    assert_eq!(
        s["cables"],
        json!([{
            "id": "peer_endpoint:if-a1:if-b1", "source_kind": "peer_endpoint",
            "name": null, "cable_id": null, "cable_type": null, "color": null, "length_cm": null,
            "endpoints": [
                {"role": "interface", "source_kind": "InfraInterfaceL3", "id": "if-a1",
                 "device_id": "dev-a", "interface_name": "eth1"},
                {"role": "interface", "source_kind": "InfraInterfaceL3", "id": "if-b1",
                 "device_id": "dev-b", "interface_name": "eth1"},
            ],
        }])
    );
}

#[tokio::test]
async fn a_missing_role_and_an_ambiguous_auto_fail_and_an_unknown_endpoint_is_a_warning() {
    let mut no_cable = demo_schema();
    drop_kinds(&mut no_cable, &["DcimCable"]);
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    serve(&t, &no_cable, &demo_data(), &instance("infrahub-demo"));
    let e = error(&fetch(&t, instance("infrahub-demo")).await);
    assert!(e.contains("schema drift"), "{e}");
    assert!(e.contains("cable_kind DcimCable: no such kind"), "{e}");
    assert_eq!(t.log().len(), 1, "no GraphQL read after the schema");
    let e = error(&fetch(&t, instance("auto")).await);
    assert!(
        e.contains("schema drift: no built-in profile matches the branch main"),
        "{e}"
    );

    let mut both = demo_schema();
    let lib = library_schema();
    for list in ["generics", "nodes"] {
        let have: BTreeSet<String> = both[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kind"].as_str().unwrap().to_string())
            .collect();
        for k in lib[list].as_array().unwrap() {
            if !have.contains(k["kind"].as_str().unwrap()) {
                both[list].as_array_mut().unwrap().push(k.clone());
            }
        }
    }
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    serve(&t, &both, &[], &instance("auto"));
    let e = error(&fetch(&t, instance("auto")).await);
    assert!(
        e.contains("the profiles infrahub-demo and infrahub-library all match"),
        "{e}"
    );

    let mut extra = demo_schema();
    extra["nodes"].as_array_mut().unwrap().push(kind(
        "DcimCircuitTermination",
        &["DcimEndpoint"],
        &["name"],
        json!([rel("cable", "DcimCable")]),
    ));
    let mut db = demo_data();
    db.push(json!({"__typename": "DcimCircuitTermination", "id": "ct-1", "name": "ct-1"}));
    db.push(
        json!({"__typename": "DcimCable", "id": "cb-4", "name": "cable-4", "type": "smf",
                   "endpoints": ["ct-1", "i-l2-e1"]}),
    );
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let inst = instance("auto");
    serve(&t, &extra, &db, &inst);
    let s = parsed(&fetch(&t, inst).await);
    assert_eq!(
        s["meta"]["schema_warnings"],
        json!([
            "the endpoint kind DcimCircuitTermination has no role in the profile infrahub-demo"
        ])
    );
    assert_eq!(
        item(&s["cables"], "cb-4")["endpoints"][0],
        json!({"role": "unknown", "source_kind": "DcimCircuitTermination", "id": "ct-1"})
    );
}

#[tokio::test]
async fn the_token_goes_in_its_header_and_a_graphql_error_or_a_short_page_fails_the_read() {
    let secret = Secret::InfrahubKey(TOKEN.into());
    assert_eq!(
        rsim_collect::https::key_header(&secret),
        Some(("x-infrahub-key", TOKEN.to_string()))
    );
    assert!(!format!("{secret:?}").contains(TOKEN));

    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    t.reply_status(ID, "/api/schema?branch=main", 401, "the token is refused");
    let e = error(&fetch(&t, instance("auto")).await);
    assert_eq!(e, "command: the schema: not authorized: HTTP 401");

    let inst = instance("auto");
    let plan = infrahub::plan(&demo_schema(), "auto", "main").unwrap();
    let devices = plan.target("devices").unwrap();
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    serve(&t, &demo_schema(), &demo_data(), &inst);
    t.reply(
        ID,
        &graphql("main", &page_body(&devices.query, 2, 2)),
        Ok(json!({"data": null, "errors": [{"message": "Cannot query field 'rack' on type 'DcimDevice'"}]})
            .to_string()
            .into_bytes()),
    );
    let e = error(&fetch(&t, inst.clone()).await);
    assert!(
        e.contains("the read of DcimDevice: GraphQL error: Cannot query field 'rack'"),
        "{e}"
    );

    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    serve(&t, &demo_schema(), &demo_data(), &inst);
    t.reply(
        ID,
        &graphql("main", &page_body(&devices.query, 2, 2)),
        Ok(json!({"data": {"DcimDevice": {"count": 5, "edges": [
            {"node": {"id": "d-leaf2", "__typename": "DcimPhysicalDevice"}}]}}})
        .to_string()
        .into_bytes()),
    );
    let e = error(&fetch(&t, inst).await);
    assert!(
        e.contains("the read of DcimDevice: the pages ended at 3 of 5 nodes"),
        "{e}"
    );

    let branch = Instance {
        branch: "release/1.0".into(),
        ..instance("auto")
    };
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    serve(&t, &demo_schema(), &demo_data(), &branch);
    let raw = fetch(&t, branch).await;
    assert_eq!(parsed(&raw)["meta"]["branch"], "release/1.0");
    let log = t.log();
    assert_eq!(log[0].1, "/api/schema?branch=release%2F1.0");
    assert!(log[1].1.starts_with("POST /graphql/release%2F1.0 "));
    assert!(
        plan.targets
            .iter()
            .all(|t| infrahub::query::read_only(&t.query))
    );
    assert!(!infrahub::query::read_only(
        "mutation { DcimCableDelete(data: {id: \"x\"}) { ok } }"
    ));
}

#[tokio::test]
async fn conflicting_interface_ids_fail_in_either_order() {
    let mut db = demo_data();
    let mut duplicate = record(&db, "i-l1-e1").unwrap().clone();
    duplicate["name"] = json!("Ethernet1/99");
    db.push(duplicate);
    for _ in 0..2 {
        let t = Arc::new(FakeTransport::new(Duration::ZERO));
        let inst = instance("auto");
        serve(&t, &demo_schema(), &db, &inst);
        assert!(error(&fetch(&t, inst).await).contains("conflicting interface ID"));
        db.reverse();
    }
}

#[tokio::test(start_paused = true)]
async fn failed_second_page_retains_the_complete_inventory_until_recovery_or_verified_empty() {
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let inst = instance("auto");
    let schema = demo_schema();
    let plan = infrahub::plan(&schema, "auto", "main").unwrap();
    let second = graphql(
        "main",
        &page_body(&plan.target("devices").unwrap().query, 2, 2),
    );
    let src = InfrahubSource::new(t.clone()).with_instance(ID, inst.clone());
    let mut run = crate::refresh::Refresh::new(device(), Arc::new(src));
    serve(&t, &schema, &demo_data(), &inst);
    run.cycle().await;
    let (good, first) = run.current("devices");
    assert_eq!(
        ids(&first),
        ["ctl-1", "d-leaf1", "d-leaf2", "pc-1", "v-fw1"]
    );
    t.clear_log();
    t.reply(
        ID,
        &second,
        Ok(
            json!({"errors":[{"message":"incomplete page"}],"data":null})
                .to_string()
                .into_bytes(),
        ),
    );
    run.cycle().await;
    assert!(t.log().contains(&(ID.into(), second.clone())));
    run.retained(&good);
    serve(&t, &schema, &demo_data(), &inst);
    run.cycle().await;
    let (restored, values) = run.current("devices");
    assert_eq!(values, first);
    assert_eq!(restored.blob, good.blob);
    assert!(restored.collected_at > good.collected_at);
    t.clear_log();
    serve(&t, &schema, &[], &inst);
    run.cycle().await;
    assert!(!t.log().contains(&(ID.into(), second)));
    for name in ["devices", "locations", "cables"] {
        assert_eq!(run.current(name).1, json!([]));
    }
}
