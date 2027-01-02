//! The route of the masked source lines of a span, on the fixture store and
//! on a store with a section that has no mask.

use std::path::Path;

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_store::{Class, DeviceUpdate, Format, SectionEntry, SectionStatus, Store};
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

const PORT: u16 = 8787;

fn state(store: &Path) -> State {
    State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(store.display().to_string()),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
}

fn req(method: &str, path: &str) -> Request {
    let (path, q) = path.split_once('?').unwrap_or((path, ""));
    Request {
        method: method.into(),
        path: path.into(),
        query: url::form_urlencoded::parse(q.as_bytes())
            .into_owned()
            .collect(),
        headers: [("host".to_string(), format!("127.0.0.1:{PORT}"))].into(),
        body: Vec::new(),
        peer: None,
    }
}

fn get(s: &State, path: &str) -> Response {
    handle(s, &req("GET", path))
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

/// The identifier of the snapshot twin of the store of a server.
fn twin(s: &State) -> String {
    let r = get(s, "/v1/twins/store");
    assert_eq!(r.status, 307);
    r.header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

/// The file name of a section of the newest snapshot of a data folder.
#[allow(clippy::disallowed_methods)]
fn file_of(dir: &Path, device: &str, section: &str) -> String {
    let keys = fixture_store::keys(dir);
    let store = Store::open_read(dir.join("store"), keys).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let blob = snap.devices[device].section(section).unwrap().blob.unwrap();
    format!("{device}/{section}@{}", &blob.to_string()[..12])
}

fn fixture_lines(rel: &str) -> usize {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsim-ingest/tests/fixtures")
        .join(rel);
    let c = rsim_store::canonical(Format::Json, &std::fs::read(p).unwrap()).unwrap();
    String::from_utf8(c).unwrap().lines().count()
}

#[allow(clippy::disallowed_methods)]
fn fixture_dir(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write(&dir);
    dir
}

const VYOS: &[u8] = include_bytes!("../../../rsim-ingest/tests/fixtures/vyos/r1-config.json");

/// Function coverage in the canonical r1 fixture, independent of the
/// server's span index. Only the four credential lines change.
pub(super) fn vyos_page(file: &str, first: usize, last: usize) -> Value {
    const SPANS: &[(usize, usize)] = &[
        (1, 1),
        (6, 16),
        (30, 131),
        (136, 141),
        (145, 248),
        (253, 255),
        (258, 287),
        (293, 305),
        (308, 324),
        (330, 351),
        (367, 390),
        (394, 460),
        (465, 469),
        (478, 478),
    ];
    let canonical = String::from_utf8(rsim_store::canonical(Format::Json, VYOS).unwrap()).unwrap();
    let raw: Vec<_> = canonical.lines().collect();
    assert_eq!(raw.len(), 505);
    let shown = last.min(first + 199);
    let mut lines = vec![];
    let mut gaps = vec![];
    let mut labels = vec![];
    let mut next = first;
    let mut gap = |a, b| {
        gaps.push(json!({"first_line":a,"last_line":b}));
        labels.push(if a == b {
            format!("{a}")
        } else {
            format!("{a}-{b}")
        });
    };
    for number in first..=shown {
        if SPANS.iter().any(|&(a, b)| (a..=b).contains(&number)) {
            if number > next {
                gap(next, number - 1);
            }
            next = number + 1;
            let text = match number {
                295 | 425 | 455 => r#"          "password": "<secret>","#,
                323 => r#"        "private-key": "<secret>""#,
                _ => raw[number - 1],
            };
            lines.push(json!({"number":number,"text":text}));
        }
    }
    if next <= shown {
        gap(next, shown);
    }
    let mut note = vec![];
    if !labels.is_empty() {
        note.push(format!("lines {} are outside every source span of a function of the twin or not in the section and are left out",labels.join(", ")));
    }
    if last > shown {
        note.push(format!(
            "the answer has at most 200 lines; lines {} to {last} are cut",
            shown + 1
        ));
    }
    json!({"file":file,"first_line":first,"last_line":last,"lines":lines,"left_out":gaps,
        "cut":last-shown,"note":(!note.is_empty()).then(||note.join("; "))})
}

/// The served lines of a range of a file, or the code of the refusal.
fn served(s: &State, id: &str, file: &str, first: usize, last: usize) -> Result<Value, String> {
    let r = get(
        s,
        &format!("/v1/twins/{id}/sources?file={file}&lines={first}-{last}"),
    );
    let v = json(&r);
    match r.status {
        200 => Ok(v),
        403 => Err(v["code"].as_str().unwrap().to_string()),
        n => panic!("{n}: {v}"),
    }
}

#[test]
fn the_lines_of_a_vyos_config_have_no_secret_and_the_same_bytes_each_time() {
    let dir = fixture_dir("rsim-api-sources-vyos");
    let s = state(&dir);
    let id = twin(&s);
    let file = file_of(&dir, "r1", "config");
    let n = fixture_lines("vyos/r1-config.json");
    assert_eq!(n, 505);
    let mut first = 1;
    let mut seen = 0;
    let mut given = 0;
    while first <= n {
        let last = (first + 199).min(n);
        let path = format!("/v1/twins/{id}/sources?file={file}&lines={first}-{last}");
        let r = get(&s, &path);
        assert_eq!(get(&s, &path).body, r.body);
        let text = String::from_utf8(r.body.clone()).unwrap();
        let secrets = ["FAKEVYOSPASSWORD", "FAKEPEERGROUPPASSWORD", "BBBB"];
        for (i, secret) in secrets.into_iter().enumerate() {
            assert!(!text.contains(secret), "secret {i} in lines {first}-{last}");
        }
        assert_eq!(r.status, 200, "{text}");
        let v = json(&r);
        assert_eq!(v["kind"], "source_lines");
        assert_eq!(v["source"]["cut"], 0);
        let lines = v["source"]["lines"].as_array().unwrap();
        assert_eq!(v["source"], vyos_page(&file, first, last), "{first}-{last}");
        let left: usize = v["source"]["left_out"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (x["last_line"].as_u64().unwrap() - x["first_line"].as_u64().unwrap() + 1) as usize
            })
            .sum();
        assert_eq!(lines.len() + left, last - first + 1);
        given += lines.len();
        seen += lines
            .iter()
            .filter(|l| l["text"].as_str().unwrap().contains("<secret>"))
            .count();
        first = last + 1;
    }
    assert!(given > 0);
    assert_eq!(seen, 4);
}

#[test]
fn a_long_span_is_cut_with_a_note() {
    let dir = fixture_dir("rsim-api-sources-cut");
    let s = state(&dir);
    let id = twin(&s);
    let file = file_of(&dir, "r1", "config");
    let n = fixture_lines("vyos/r1-config.json");
    assert!(n > 210, "{n}");
    let v = served(&s, &id, &file, 1, n).unwrap();
    assert_eq!(v["source"], vyos_page(&file, 1, n));
    let lines = v["source"]["lines"].as_array().unwrap();
    assert!(!lines.is_empty() && lines.len() <= 200);
    assert!(lines.iter().all(|l| l["number"].as_u64().unwrap() <= 200));
    assert_eq!(v["source"]["cut"], n - 200);
    assert!(v["source"]["note"].as_str().unwrap().contains("cut"));
}

#[test]
fn a_span_out_of_order_is_refused() {
    let dir = fixture_dir("rsim-api-sources-range");
    let s = state(&dir);
    let id = twin(&s);
    let file = file_of(&dir, "r1", "config");
    for lines in ["0-3", "9-3", "a-b"] {
        let r = get(
            &s,
            &format!("/v1/twins/{id}/sources?file={file}&lines={lines}"),
        );
        assert_eq!(r.status, 422, "{lines}");
        assert_eq!(json(&r)["code"], "invalid_query", "{lines}");
    }
    // A file that is not a section of the snapshot.
    let other = format!("{}@000000000000", file.split_once('@').unwrap().0);
    let r = get(
        &s,
        &format!("/v1/twins/{id}/sources?file={other}&lines=1-2"),
    );
    assert_eq!(r.status, 404);
    assert_eq!(json(&r)["code"], "no_source_text");
}

#[test]
fn no_answer_gives_the_line_count_of_a_section() {
    let dir = fixture_dir("rsim-api-sources-count");
    let s = state(&dir);
    let id = twin(&s);
    let file = file_of(&dir, "r1", "config");
    let n = fixture_lines("vyos/r1-config.json");
    let mut padded: Value = serde_json::from_slice(VYOS).unwrap();
    padded["service"]["dns"]["forwarding"]["listen-address"] = json!(vec!["FAKE-EXTRA"; 250]);
    let bytes = serde_json::to_vec(&padded).unwrap();
    let second = dir.join("padded");
    fixture_store::write_vyos_config(&second, &bytes);
    let second_state = state(&second);
    let other = twin(&second_state);
    let other_file = file_of(&second, "r1", "config");
    assert_ne!(file, other_file);
    assert!(
        String::from_utf8(rsim_store::canonical(Format::Json, &bytes).unwrap())
            .unwrap()
            .lines()
            .count()
            > n + 200
    );
    for (first, last) in [
        (1, 999_999),
        (2, 999_999),
        (n + 1, n + 1000),
        (n + 1, 999_999),
    ] {
        let r = get(
            &s,
            &format!("/v1/twins/{id}/sources?file={file}&lines={first}-{last}"),
        );
        let v = json(&r);
        let text = v.to_string();
        let reply = get(
            &second_state,
            &format!("/v1/twins/{other}/sources?file={other_file}&lines={first}-{last}"),
        );
        assert_eq!(r.status, reply.status, "{first}-{last}: {}", json(&reply));
        let mut more = json(&reply);
        if first <= n {
            assert_eq!(v["source"], vyos_page(&file, first, last));
            assert_eq!(more["source"], vyos_page(&other_file, first, last));
            let mut keys: Vec<_> = more
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(keys, ["kind", "rsim_json", "source", "topology", "twin"]);
            assert_eq!(v.as_object().unwrap().len(), keys.len());
            assert_eq!(more["twin"]["id"], other);
            assert_eq!(v["twin"]["id"], id);
        } else {
            let expected = format!(
                "lines {first}-{last} of {other_file} are outside every source span of a function of the twin {other}, so they are not given"
            );
            assert_eq!(more["detail"], expected);
            more["detail"] = json!(expected.replace(&other_file, &file).replace(&other, &id));
            assert_eq!(v, more);
        }
        assert!(
            !text.contains(&format!("{n} lines")),
            "{first}-{last}: {text}"
        );
        assert!(!text.contains("beyond"), "{first}-{last}: {text}");
        if first > n {
            assert_eq!(r.status, 403, "{first}-{last}: {text}");
            assert_eq!(v["code"], "not_a_source_span");
            continue;
        }
        assert_eq!(r.status, 200, "{first}-{last}: {text}");
        let lines = v["source"]["lines"].as_array().unwrap();
        assert!(
            lines
                .iter()
                .all(|l| l["number"].as_u64().unwrap() <= n as u64)
        );
        let left_out = v["source"]["left_out"].as_array().unwrap();
        let shown = last.min(first + 199);
        let mut seen: Vec<u64> = lines
            .iter()
            .map(|l| l["number"].as_u64().unwrap())
            .collect();
        for r in left_out {
            seen.extend(r["first_line"].as_u64().unwrap()..=r["last_line"].as_u64().unwrap());
        }
        seen.sort_unstable();
        assert_eq!(
            seen,
            (first as u64..=shown as u64).collect::<Vec<_>>(),
            "{first}-{last}: {text}"
        );
    }
}

#[test]
fn a_unifi_section_is_not_served_by_its_rows() {
    let dir = fixture_dir("rsim-api-sources-rows");
    let s = state(&dir);
    let id = twin(&s);
    for section in ["devices", "clients", "wlans"] {
        let file = file_of(&dir, "site1", section);
        for (first, last) in [(1, 1), (1, 40), (2, 2)] {
            assert_eq!(
                served(&s, &id, &file, first, last).unwrap_err(),
                "not_a_source_span",
                "{file}:{first}-{last}"
            );
        }
        let r = get(
            &s,
            &format!("/v1/twins/{id}/sources?file={file}%23row&lines=1-1"),
        );
        assert_eq!(r.status, 404, "{file}");
        let denied = json(&r);
        assert_eq!(denied["code"], "no_source_text");
        assert!(
            denied["detail"]
                .as_str()
                .unwrap()
                .contains(&format!("{file}#row names the rows")),
            "{denied}"
        );
        let r = get(
            &s,
            &format!("/v1/twins/{id}/sources?file={file}#row&lines=1-1"),
        );
        assert_eq!(r.status, 404, "{file}");
        assert_eq!(json(&r)["code"], "no_source_text", "{file}");
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn conflicting_neighbours_block_the_routed_link_in_the_table_and_topology() {
    for conflict in [true, false] {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-arp-{conflict}"));
        let _ = std::fs::remove_dir_all(&dir);
        fixture_store::write_triangle(&dir);
        let keys = fixture_store::keys(&dir);
        let store = Store::open(dir.join("store"), keys).unwrap();
        let mut base = store.latest().unwrap().unwrap();
        let time = fixture_store::TIME + 1000;
        let mut cycle = store.begin(time).unwrap();
        for name in ["r1", "r2"] {
            let mut router = base.devices.remove(name).unwrap();
            let lldp = router
                .sections
                .iter_mut()
                .find(|e| e.name == "lldp")
                .unwrap();
            let mut doc: Value =
                serde_json::from_slice(&store.read_blob(&lldp.blob.unwrap()).unwrap()).unwrap();
            let rows = doc["TABLE_nbor_detail"]["ROW_nbor_detail"]
                .as_array_mut()
                .unwrap();
            rows.retain(|r| r["l_port_id"] != "Eth1/1");
            if name == "r1" && conflict {
                for peer in ["r2", "r3"] {
                    rows.push(
                        json!({"l_port_id":"Eth1/1","sys_name":peer,"port_id":"Ethernet1/3"}),
                    );
                }
            }
            let hash = store.put_blob(doc.to_string().as_bytes()).unwrap();
            lldp.blob = Some(hash);
            lldp.change_hash = Some(hash);
            lldp.collected_at = Some(time);
            cycle
                .add(DeviceUpdate {
                    device: name.into(),
                    vendor: router.vendor,
                    collected_at: time,
                    sections: router.sections,
                    tables: Default::default(),
                    management_address: None,
                    ssh_host_key: None,
                    other_names: Vec::new(),
                    ha: rsim_store::HaSetting::None,
                })
                .unwrap();
        }
        cycle.prepare().unwrap().unwrap().publish().unwrap();
        let s = state(&dir);
        let id = twin(&s);
        let table = json(&get(
            &s,
            &format!("/v1/twins/{id}/tables/links/rows?columns=device,peer_device"),
        ));
        let rows = table["rows"].as_array().unwrap();
        for (a, b) in [("r1", "r2"), ("r2", "r1")] {
            assert_eq!(rows.contains(&json!([a, b])), !conflict, "{table}");
            assert!(rows.contains(&json!([a, "r3"])), "{table}");
        }
        let graph = json(&get(&s, &format!("/v1/twins/{id}/topology?layer=physical")));
        assert_eq!(
            graph["edges"].as_array().unwrap().len(),
            if conflict { 2 } else { 3 },
            "{graph}"
        );
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_links_table_keeps_each_vpc_members_neighbour_rows_separate() {
    for member in [false, true] {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-vpc-{member}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(dir.join("store"), fixture_store::keys(&dir)).unwrap();
        let mut cycle = store.begin(fixture_store::TIME).unwrap();
        let link = |port: u32, peer: &str, remote: u32| {
            json!({
                "l_port_id": format!("port-channel{port}"), "sys_name":peer,
                "port_id":format!("port-channel{remote}")
            })
        };
        for (name, other) in [("a", "b"), ("b", "a"), ("c", "")] {
            let mut cfg = format!("hostname {name}\nvlan 1,10\n");
            let mut sections = Vec::new();
            let mut add = |name: &str, data: String| {
                let blob = store.put_blob(data.as_bytes()).unwrap();
                let config = name == "config";
                sections.push(SectionEntry {
                    name: name.into(),
                    command: name.into(),
                    class: if config {
                        Class::Configuration
                    } else {
                        Class::Observation
                    },
                    format: if config { Format::Text } else { Format::Json },
                    change_hash: Some(blob),
                    blob: Some(blob),
                    status: SectionStatus::Fresh,
                    collected_at: Some(fixture_store::TIME),
                });
            };
            let (ports, rows) = if name == "c" {
                (vec![30], [link(30, "b", 20), link(30, "a", 20)])
            } else {
                cfg.push_str("vpc domain 10\n  peer-keepalive destination 192.0.2.250\n");
                add(
                    "vpc",
                    json!({"vpc-domain-id":"10", "vpc-peer-status":"peer-ok",
                    "TABLE_peerlink":{"ROW_peerlink":[{"peerlink-ifindex":"Po1"}]}})
                    .to_string(),
                );
                (vec![1, 20], [link(1, other, 1), link(20, "c", 30)])
            };
            let mut interfaces = Vec::new();
            for n in ports {
                cfg.push_str(&format!("interface port-channel{n}\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 10\n  no shutdown\n"));
                if n == 1 {
                    cfg.push_str("  vpc peer-link\n");
                } else if n == 20 && (member || name == "a") {
                    cfg.push_str("  vpc 20\n");
                }
                interfaces.push(json!({"interface":format!("port-channel{n}"), "admin_state":"up","state":"up"}));
            }
            add("config", cfg);
            add(
                "interfaces",
                json!({"TABLE_interface":{"ROW_interface":interfaces}}).to_string(),
            );
            add(
                "lldp",
                json!({"TABLE_nbor_detail":{"ROW_nbor_detail":rows}}).to_string(),
            );
            cycle
                .add(DeviceUpdate {
                    device: name.into(),
                    vendor: "nxos".into(),
                    collected_at: fixture_store::TIME,
                    sections,
                    tables: Default::default(),
                    management_address: None,
                    ssh_host_key: None,
                    other_names: Vec::new(),
                    ha: rsim_store::HaSetting::None,
                })
                .unwrap();
        }
        cycle.prepare().unwrap().unwrap().publish().unwrap();
        let s = state(&dir);
        let id = twin(&s);
        let edges = json(&get(&s, &format!("/v1/twins/{id}/topology?layer=physical")));
        assert_eq!(
            edges["edges"].as_array().unwrap().len(),
            if member { 3 } else { 1 },
            "{edges}"
        );
        let table = json(&get(
            &s,
            &format!("/v1/twins/{id}/tables/links/rows?columns=device,peer_device,provenance"),
        ));
        let links = table["rows"].as_array().unwrap();
        let mut physical = vec![("a", "b")];
        if member {
            physical.extend([("a", "c"), ("b", "c")]);
        }
        let mut actual: Vec<_> = edges["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| (edge["from"].as_str().unwrap(), edge["to"].as_str().unwrap()))
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, physical, "member={member}");
        let mut directed: Vec<_> = physical
            .iter()
            .flat_map(|&(a, b)| [(a, b), (b, a)])
            .collect();
        directed.sort_unstable();
        let mut actual: Vec<_> = links
            .iter()
            .map(|r| (r[0].as_str().unwrap(), r[1].as_str().unwrap()))
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, directed, "member={member}");
        assert_eq!(links.len(), if member { 6 } else { 2 }, "{links:?}");
        for row in links {
            let local = row[0].as_str().unwrap();
            let far = row[1].as_str().unwrap();
            let mut expected = Vec::new();
            for (device, peer) in [(local, far), (far, local)] {
                let n = match (device, peer) {
                    ("c", "a") | ("a" | "b", "c") => 2,
                    _ => 1,
                };
                let file = format!("{}#row", file_of(&dir, device, "lldp"));
                expected.push(format!("{file}:{n}-{n}"));
                let reply = get(
                    &s,
                    &format!("/v1/twins/{id}/sources?file={file}&lines={n}-{n}"),
                );
                assert_eq!(json(&reply)["code"], "no_source_text");
            }
            let mut proof: Vec<_> = row[2]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| s.contains("/lldp@"))
                .collect();
            proof.sort_unstable();
            expected.sort();
            assert_eq!(proof, expected, "{row}");
        }
    }
}

#[test]
fn a_built_in_topology_has_no_source_text() {
    let dir = fixture_dir("rsim-api-sources-builtin");
    let s = state(&dir);
    let r = get(
        &s,
        "/v1/twins/builtin.leaf-spine/sources?file=leaf1.conf&lines=1-2",
    );
    assert_eq!(r.status, 404);
    assert_eq!(json(&r)["code"], "no_source_text");
}

#[test]
fn a_step_gives_the_masked_lines_of_its_spans_on_request() {
    let dir = fixture_dir("rsim-api-sources-step");
    let s = state(&dir);
    let id = twin(&s);
    let mut r = req("POST", &format!("/v1/twins/{id}/queries"));
    r.body = json!({
        "source.ip": "192.0.2.70",
        "destination.ip": "192.0.2.50",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 8123
    })
    .to_string()
    .into_bytes();
    let r = handle(&s, &r);
    assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
    let q = r.header("location").unwrap().to_string();
    let answer = json(&get(&s, &format!("{q}?form=full")));
    let steps = answer["answer"]["branches"][0]["steps"].as_array().unwrap();
    let at = 8;
    let file = file_of(&dir, "r1", "config");
    let span = json!([{"file":file,"first_line":274,"last_line":277}]);
    assert_eq!(steps[at]["function"], "r1/in/eth0.110");
    assert_eq!(steps[at]["provenance"], span);
    let plain = json(&get(&s, &format!("{q}/branches/0/steps/{at}")));
    assert!(plain.get("source_lines").is_none());
    let v = json(&get(
        &s,
        &format!("{q}/branches/0/steps/{at}?source_lines=true"),
    ));
    assert_eq!(plain["trace_step"]["provenance"], span);
    assert_eq!(v["trace_step"], plain["trace_step"]);
    assert_eq!(v["source_lines"], json!([vyos_page(&file, 274, 277)]));
}

/// A data folder with one device of a vendor with no mask.
#[allow(clippy::disallowed_methods)]
fn no_mask_store(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap();
    let blob = store
        .put_blob(b"config system admin\n  set password FAKEPASSWORD\nend\n")
        .unwrap();
    let mut c = store.begin(1).unwrap();
    c.add(DeviceUpdate {
        device: "fw1".into(),
        vendor: "fortios".into(),
        collected_at: 1,
        sections: vec![SectionEntry {
            name: "config".into(),
            command: "show full-configuration".into(),
            class: Class::Configuration,
            format: Format::Text,
            change_hash: Some(blob),
            blob: Some(blob),
            status: SectionStatus::Fresh,
            collected_at: Some(1),
        }],
        tables: Default::default(),
        management_address: None,
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: rsim_store::HaSetting::None,
    })
    .unwrap();
    c.prepare().unwrap().unwrap().publish().unwrap();
}

#[test]
fn a_section_of_a_vendor_with_no_mask_is_not_served() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-sources-no-mask");
    no_mask_store(&dir);
    let s = state(&dir);
    let id = twin(&s);
    let file = file_of(&dir, "fw1", "config");
    // The FortiOS sample exercises the coverage guard, separate from the
    // missing-mask guard below.

    let r = get(&s, &format!("/v1/twins/{id}/sources?file={file}&lines=1-2"));
    assert_eq!(r.status, 403);
    let v = json(&r);
    // The device is not lowered, so no span names its config and the span
    // gate refuses it before the mask is asked.
    assert_eq!(v["code"], "not_a_source_span", "{v}");
    assert!(!String::from_utf8_lossy(&r.body).contains("FAKEPASSWORD"));

    // Retain a genuinely indexed VyOS function span and simulate an
    // unsupported format for that section before mask dispatch.
    let indexed = fixture_dir("rsim-api-sources-indexed");
    let file = file_of(&indexed, "r1", "config");
    let mut model = rsim_cli::model::load_store(indexed.to_str().unwrap()).unwrap();
    let source = model.source.as_mut().unwrap();
    let index = rsim_cli::sources::SpanIndex::of(&model.twin);
    assert_eq!(index.covered(&file, 295, 295), [(295, 295)]);
    source.spans.set(index).unwrap();
    source
        .snapshot
        .devices
        .get_mut("r1")
        .unwrap()
        .sections
        .iter_mut()
        .find(|e| e.name == "config")
        .unwrap()
        .format = Format::Text;
    let denied = rsim_cli::sources::text(&model, &file, 295, 295).unwrap_err();
    assert_eq!(denied.code.as_str(), "not_masked");
    assert!(!denied.detail.contains("FAKEVYOSPASSWORD"));
    assert!(!denied.detail.contains("FAKEPEERGROUPPASSWORD"));
}

/// A data folder with the VyOS router `r1` of the fixture, whose config has
/// a container section, and the canonical lines of that config.
#[allow(clippy::disallowed_methods)]
fn container_store(dir: &Path) -> Vec<String> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsim-ingest/tests/fixtures/vyos/r1-config.json");
    let mut config: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    config["container"] = json!({"name": {"app": {
        "image": "registry.example/app:1",
        "environment": {"MODE": {"value": "kept-mode"}},
        "label": {"traefik.example.users": {"value": "admin:$apr1$FAKESALT$FAKEHASH"}}
    }}});
    let bytes = config.to_string().into_bytes();
    let store = Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap();
    let blob = store.put_blob(&bytes).unwrap();
    let mut c = store.begin(1).unwrap();
    c.add(DeviceUpdate {
        device: "r1".into(),
        vendor: "vyos".into(),
        collected_at: 1,
        sections: vec![SectionEntry {
            name: "config".into(),
            command: "config".into(),
            class: Class::Configuration,
            format: Format::Json,
            change_hash: Some(blob),
            blob: Some(blob),
            status: SectionStatus::Fresh,
            collected_at: Some(1),
        }],
        tables: Default::default(),
        management_address: None,
        ssh_host_key: None,
        other_names: Vec::new(),
        ha: rsim_store::HaSetting::None,
    })
    .unwrap();
    c.prepare().unwrap().unwrap().publish().unwrap();
    let canon = rsim_store::canonical(Format::Json, &bytes).unwrap();
    String::from_utf8(canon)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The first and the last line number of the container section.
fn container_lines(lines: &[String]) -> (usize, usize) {
    let i = lines
        .iter()
        .position(|l| l.trim_start().starts_with("\"container\""))
        .unwrap();
    let indent = lines[i].len() - lines[i].trim_start().len();
    let j = (i + 1..lines.len())
        .find(|&j| {
            let l = &lines[j];
            l.len() - l.trim_start().len() == indent && l.trim_start().starts_with('}')
        })
        .unwrap();
    (i + 1, j + 1)
}

#[test]
fn a_range_outside_every_span_is_refused() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-sources-outside");
    let lines = container_store(&dir);
    let (a, b) = container_lines(&lines);
    let s = state(&dir);
    let id = twin(&s);
    let file = file_of(&dir, "r1", "config");
    assert_eq!(
        served(&s, &id, &file, a, b).unwrap_err(),
        "not_a_source_span"
    );
    for n in a..=b {
        let r = get(&s, &format!("/v1/twins/{id}/sources?file={file}&lines={n}"));
        assert_eq!(r.status, 403, "line {n}");
        let text = String::from_utf8_lossy(&r.body).to_string();
        assert_eq!(json(&r)["code"], "not_a_source_span", "line {n}");
        for word in ["registry.example", "traefik", "kept-mode", "FAKE"] {
            assert!(!text.contains(word), "{word} in line {n}");
        }
    }
}

#[test]
fn a_partly_covered_range_gives_only_the_covered_lines() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-sources-partly");
    let lines = container_store(&dir);
    let (a, b) = container_lines(&lines);
    let s = state(&dir);
    let id = twin(&s);
    let file = file_of(&dir, "r1", "config");
    assert_eq!((a, b), (2, 18));
    // The state-policy function starts at line 6 plus 17 container lines.
    let k = 23;
    let start = r#"      "state-policy": {"#;
    assert_eq!(lines[k - 1], start);
    let v = served(&s, &id, &file, a, k).unwrap();
    assert_eq!(v["source"]["lines"], json!([{"number":k,"text":start}]));
    assert_eq!(
        v["source"]["left_out"],
        json!([{"first_line": a, "last_line": k - 1}])
    );
    assert!(v["source"]["note"].as_str().unwrap().contains("left out"));
    let text = v.to_string();
    for word in ["registry.example", "traefik", "kept-mode", "FAKE"] {
        assert!(!text.contains(word), "{word}");
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn each_span_of_a_step_is_served_whole() {
    let dir = fixture_dir("rsim-api-sources-whole");
    let s = state(&dir);
    let id = twin(&s);
    let mut r = req("POST", &format!("/v1/twins/{id}/queries"));
    r.body = json!({
        "source.ip": "192.0.2.70",
        "destination.ip": "192.0.2.50",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 8123
    })
    .to_string()
    .into_bytes();
    let q = handle(&s, &r).header("location").unwrap().to_string();
    let answer = json(&get(&s, &format!("{q}?form=full")));
    let steps = answer["answer"]["branches"][0]["steps"].as_array().unwrap();
    let mut seen = 0;
    let mut rows = 0;
    let config = file_of(&dir, "r1", "config");
    let client = |n| json!({"file":format!("{}#row",file_of(&dir,"site1","clients")),"first_line":n,"last_line":n});
    let device = |n| json!({"file":format!("{}#row",file_of(&dir,"site1","devices")),"first_line":n,"last_line":n});
    let wlan = json!({"file":format!("{}#row",file_of(&dir,"site1","wlans")),"first_line":1,"last_line":1});
    let section = |a, b| json!({"file":config,"first_line":a,"last_line":b});
    let table = |name: &str, n| {
        let store = Store::open_read(dir.join("store"), fixture_store::keys(&dir)).unwrap();
        let snap = store.latest().unwrap().unwrap();
        let section = if name == "routes" {
            "routes_ipv4"
        } else {
            name
        };
        let hash = snap.devices["r1"].section(section).unwrap().blob.unwrap();
        json!({"file":format!("r1/{name}@{hash}#row"),"first_line":n,"last_line":n})
    };
    let link = table("links", 1);
    let route = table("routes", 2);
    let zones = vec![
        section(145, 169),
        section(170, 200),
        section(201, 221),
        section(222, 248),
    ];
    let mut policy = zones.clone();
    policy.push(section(33, 40));
    let expected = [
        (
            "ap1/host/wlan/guest",
            vec![client(2), device(1), link.clone()],
        ),
        ("ap1/wlan/guest/in", vec![wlan]),
        ("ap1/mac", vec![device(2), device(1), link.clone()]),
        ("ap1/port/1/out", vec![device(2), device(1)]),
        ("sw1/port/3/in", vec![device(1)]),
        ("sw1/mac", vec![device(1), link.clone()]),
        ("sw1/port/1/out", vec![device(1)]),
        ("r1/handoff/eth0", vec![device(1), link.clone()]),
        ("r1/in/eth0.110", vec![section(274, 277)]),
        ("r1/vrf", vec![section(1, 1)]),
        ("r1/zone-src", zones.clone()),
        ("r1/session-lookup", vec![section(6, 16)]),
        ("r1/pbr", vec![section(367, 390)]),
        ("r1/dnat", vec![section(1, 1)]),
        ("r1/route", vec![section(1, 1), route]),
        ("r1/zone-dst", zones),
        ("r1/local-out", vec![section(1, 1)]),
        ("r1/policy", policy),
        ("r1/snat", vec![section(330, 342), section(343, 351)]),
        ("r1/session-commit", vec![section(6, 16)]),
        ("r1/nexthop", vec![section(1, 1), client(1)]),
        ("r1/out/eth0.10", vec![section(267, 273), device(1), link]),
        ("sw1/port/1/in", vec![device(1)]),
        ("sw1/mac", vec![device(1), client(1)]),
        ("sw1/port/2/out", vec![device(1)]),
    ];
    assert_eq!(steps.len(), expected.len());
    for i in 0..steps.len() {
        let v = json(&get(
            &s,
            &format!("{q}/branches/0/steps/{i}?source_lines=true"),
        ));
        let (function, spans) = &expected[i];
        assert_eq!(steps[i]["function"], *function, "step {i}");
        assert_eq!(steps[i]["provenance"], json!(spans), "step {i}");
        assert_eq!(v["trace_step"]["provenance"], json!(spans), "step {i}");
        let sources = v["source_lines"].as_array().unwrap();
        assert_eq!(sources.len(), spans.len(), "step {i}");
        for (src, span) in sources.iter().zip(spans) {
            for key in ["file", "first_line", "last_line"] {
                assert_eq!(src[key], span[key], "step {i} {key}");
            }
            let file = src["file"].as_str().unwrap();
            if file.ends_with("#row") {
                // A row span names the rows of a table: it stays a label.
                assert_eq!(src["error"]["code"], "no_source_text", "step {i}: {src}");
                assert!(src.get("lines").is_none(), "step {i}: {src}");
                rows += 1;
                continue;
            }
            assert_eq!(file, config);
            assert!(src.get("error").is_none(), "step {i}: {src}");
            assert_eq!(src["left_out"], json!([]), "step {i}: {src}");
            let a = src["first_line"].as_u64().unwrap() as usize;
            let b = src["last_line"].as_u64().unwrap() as usize;
            assert_eq!(src["lines"].as_array().unwrap().len(), (b - a + 1).min(200));
            let r = served(&s, &id, file, a, b).unwrap();
            assert_eq!(*src, vyos_page(file, a, b), "step {i}");
            assert_eq!(r["source"], *src);
            seen += 1;
        }
    }
    assert!(seen > 0);
    assert!(rows > 0);
}
