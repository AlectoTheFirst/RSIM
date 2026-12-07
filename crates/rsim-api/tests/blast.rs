//! The blast radius and the sweep of the link failures of a scenario with
//! an added trunk, on the demo store.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_cli::blast::{self, Layers, Selector};
use rsim_cli::commands::{self, Loaded};
use rsim_cli::scenarios::Scenarios;
use rsim_cli::{SetInput, args};
use rsim_ingest::scenario::{Layer, SourcePatch};
use serde_json::{Value, json};

#[path = "../../rsim-cli/tests/support/fixture_store.rs"]
mod fixture_store;

const PORT: u16 = 8787;

/// Seeds a new data folder of the test `tag` from the committed demo
/// folder.
#[allow(clippy::disallowed_methods)]
fn seed_demo(tag: &str) -> String {
    let data: PathBuf =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-blast-{tag}"));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let keys = format!(
        "{}\n{}\n",
        hex(fixture_store::random()),
        hex(fixture_store::random())
    );
    std::fs::write(data.join("keys"), &keys).unwrap();
    let keys = rsim_store::Keys::from_hex(&keys).unwrap();
    let store = rsim_store::Store::open(data.join("store"), keys).unwrap();
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demo");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(rsim_collect::demo::seed(store, &demo))
        .unwrap();
    data.display().to_string()
}

/// A second trunk between `par-acc4` and `par-core1`: the 2 ports and the
/// link.
fn trunk() -> Vec<Layer> {
    let port = |device: &str, port: &str, far: &str| {
        Layer::Source(SourcePatch::MergeSnippet {
            device: device.into(),
            section: "config".into(),
            text: format!(
                "interface {port}\n description {far}\n switchport trunk allowed vlan 99,110,120\n switchport mode trunk\n"
            ),
        })
    };
    vec![
        port("par-core1", "TenGigabitEthernet1/0/14", "par-acc4"),
        port("par-acc4", "TenGigabitEthernet1/1/3", "par-core1"),
        Layer::parse(
            "link-add par-acc4:TenGigabitEthernet1/1/3 par-core1:TenGigabitEthernet1/0/14",
        )
        .unwrap(),
    ]
}

/// A set query from 3 hosts of `par-acc4` to one server on TCP port 443.
fn input() -> SetInput {
    let v = json!({
        "topology": "store:demo",
        "source.ip": "10.22.110.21,10.22.110.32/31",
        "destination.ip": "10.11.10.11",
        "network.transport": "tcp",
        "destination.port": "443",
    });
    args::set_query(v.as_object().unwrap(), &[]).unwrap()
}

fn text<T: serde::Serialize>(v: &T) -> String {
    rsim_cli::json::to_text(v, false)
}

fn send(s: &State, method: &str, path: &str, body: Option<&Value>) -> Response {
    let (path, q) = path.split_once('?').unwrap_or((path, ""));
    let r = Request {
        method: method.into(),
        path: path.into(),
        query: q
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (k.to_string(), v.to_string())
            })
            .collect(),
        headers: BTreeMap::from([("host".to_string(), format!("127.0.0.1:{PORT}"))]),
        body: body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
        peer: None,
    };
    handle(s, &r)
}

fn expect(r: Response, status: u16) -> Value {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

#[test]
#[ignore = "slow-e2e"]
fn a_scenario_with_an_added_trunk_has_a_blast_radius_and_a_sweep_on_the_demo_store() {
    let data = seed_demo("trunk");
    let base: Loaded = commands::load_store_at(&data, None, &[]).unwrap();
    let layers = Layers {
        layers: trunk(),
        named: None,
    };
    let twin = commands::load_on(&base, &data, &layers.layers, None).unwrap();
    assert_eq!(twin.identity.layers.len(), 3);

    // The added trunk changes no result and no path of the 3 hosts.
    let radius = blast::radius(&input(), &twin, &base, None).unwrap();
    assert_eq!(radius.against.id, base.identity.id);
    assert_eq!(radius.twin.id, twin.identity.id);
    let compared = text(&radius.compared);
    for source in ["10.22.110.21/32", "10.22.110.32/31"] {
        assert!(compared.contains(source), "{compared}");
    }
    assert_eq!(radius.changed_total, 0, "{}", text(&radius.changed));
    assert_eq!(radius.paths.counts, Default::default());
    assert_eq!(
        (
            radius.symmetry.before.as_str(),
            radius.symmetry.after.as_str()
        ),
        ("symmetric", "symmetric")
    );
    assert_eq!(radius.symmetry.regressions_total, 0);

    // The failure of each link of par-acc4 in the scenario. The twin has
    // the 79 links of the snapshot and the added trunk.
    let select = Selector {
        devices: vec!["par-acc4".into()],
        links: Vec::new(),
    };
    let sweep = || blast::sweep(&input(), &twin, &base, &data, &layers, &select, None, None);
    let o = sweep().unwrap();
    assert_eq!(o.twin.id, twin.identity.id);
    assert_eq!(o.links_total, 80);
    let members: Vec<(&str, &str)> = o
        .members
        .iter()
        .map(|m| (m.layer.as_str(), m.result.as_str()))
        .collect();
    assert_eq!(
        members,
        [
            ("link-down par-acc4:TenGigabitEthernet1/1/1", "changed"),
            ("link-down par-acc4:TenGigabitEthernet1/1/2", "same"),
            ("link-down par-acc4:TenGigabitEthernet1/1/3", "same"),
        ]
    );
    assert_eq!(o.members[2].far, ["par-core1:TenGigabitEthernet1/0/14"]);
    // With the first uplink down, the 2 hosts keep their access-port
    // attachment on par-acc4 and hit the downed uplink MAC entry there.
    // The host 10.22.110.21 has the result of the scenario.
    let lost = &o.members[0];
    assert_eq!(lost.changed_total, 1);
    let packets = text(&lost.changed[0].packets);
    assert!(packets.contains("10.22.110.32/31"), "{packets}");
    assert!(!packets.contains("10.22.110.21"), "{packets}");
    let kind = |r: &Option<rsim_contract::json::SummaryResultJson>| {
        r.as_ref().and_then(|r| r.verdict_kind.clone())
    };
    assert_eq!(kind(&lost.changed[0].before).as_deref(), Some("deliver"));
    assert_eq!(kind(&lost.changed[0].after).as_deref(), Some("unknown"));
    // Each of the 2 hosts enters par-acc4 (2 changed paths, 6 ECMP branches removed).
    assert_eq!(
        (lost.paths.added, lost.paths.removed, lost.paths.changed),
        (0, 6, 2)
    );

    // A second run gives the same bytes.
    let again = blast::radius(&input(), &twin, &base, None).unwrap();
    assert_eq!(text(&again), text(&radius));
    assert_eq!(text(&sweep().unwrap()), text(&o));
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_blast_radius_and_sweep_rest_routes_work_and_enforce_the_server_member_cap() {
    use rsim_api::handler::{Request, Settings, State, handle};
    use std::collections::BTreeMap;

    let data: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-blast-cap");
    let _ = std::fs::remove_dir_all(&data);
    fixture_store::write_triangle(&data);
    let data = data.display().to_string();
    let state = State::new(Settings {
        listen: ([127, 0, 0, 1], 8787).into(),
        store: Some(data),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    });
    let post = |path: &str, body: serde_json::Value, headers: &[(&str, &str)]| {
        let (path, q) = path.split_once('?').unwrap_or((path, ""));
        let query = q
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|s| {
                let (k, v) = s.split_once('=').unwrap_or((s, ""));
                (k.to_string(), v.to_string())
            })
            .collect();
        let mut h = BTreeMap::from([
            ("host".to_string(), "127.0.0.1:8787".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
        ]);
        for (k, v) in headers {
            h.insert((*k).to_string(), (*v).to_string());
        }
        let req = Request {
            method: "POST".into(),
            path: path.into(),
            query,
            headers: h,
            body: body.to_string().into_bytes(),
            peer: None,
        };
        let resp = handle(&state, &req);
        let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        (resp.status, json)
    };

    // Trigger initial build of `store` and read its snapshot twin ID from 307 Location.
    let req = Request {
        method: "GET".into(),
        path: "/v1/twins/store".into(),
        query: Vec::new(),
        headers: BTreeMap::from([("host".to_string(), "127.0.0.1:8787".to_string())]),
        body: Vec::new(),
        peer: None,
    };
    let resp = handle(&state, &req);
    assert_eq!(resp.status, 307);
    let snap = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .unwrap()
        .1
        .trim_start_matches("/v1/twins/")
        .to_string();

    let query_body = json!({
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "destination.port": "22",
        "ingress": "r1/Ethernet1/3",
    });

    // POST /v1/twins/{twin}/blast-radius?down=r1:Ethernet1/1
    let (status, br) = post(
        &format!("/v1/twins/{snap}/blast-radius?down=r1:Ethernet1/1"),
        query_body.clone(),
        &[],
    );
    assert_eq!(status, 200, "{br}");
    assert_eq!(br["kind"], "blast_radius");
    assert_eq!(br["paths"]["counts"]["changed"], 1, "{br}");

    // Base twin with no layer and no against is rejected.
    let (status, no_layer) = post(
        &format!("/v1/twins/{snap}/blast-radius"),
        query_body.clone(),
        &[],
    );
    assert_eq!(status, 422, "{no_layer}");
    assert_eq!(no_layer["code"], "invalid_query");

    // Non-object JSON body is rejected with 400.
    let (status, bad_body) = post(
        &format!("/v1/twins/{snap}/blast-radius?down=r1:Ethernet1/1"),
        json!([1, 2]),
        &[],
    );
    assert_eq!(status, 400, "{bad_body}");
    assert_eq!(bad_body["code"], "invalid_body");

    // POST /v1/twins/{twin}/sweep
    let (status, sw) = post(&format!("/v1/twins/{snap}/sweep"), query_body.clone(), &[]);
    assert_eq!(status, 200, "{sw}");
    assert_eq!(sw["kind"], "sweep");
    assert_eq!(sw["links_total"], 3, "{sw}");

    // Sweep on a built-in topology is refused.
    let (status, sw_builtin) = post(
        "/v1/twins/builtin.mini-enterprise/sweep",
        query_body.clone(),
        &[],
    );
    assert_eq!(status, 422, "{sw_builtin}");
    assert_eq!(sw_builtin["code"], "invalid_query");

    // Server cap (max 32) enforced on REST POST /v1/twins/{twin}/sweep
    let mut too_many = query_body.clone();
    too_many["members"] = json!(33);
    let (status, err) = post(&format!("/v1/twins/{snap}/sweep"), too_many, &[]);
    assert_eq!(status, 422, "{err}");
    assert_eq!(err["code"], "invalid_query");

    // Server cap (max 32) also enforced on HTTP POST /mcp
    let mcp_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "sweep",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": rsim_mcp::server::MODERN,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "rsim-test", "version": "1"}
            },
            "arguments": {
                "topology": "store",
                "source.ip": "203.0.113.10",
                "destination.ip": "203.0.113.74",
                "network.transport": "tcp",
                "destination.port": "22",
                "ingress": "r1/Ethernet1/3",
                "members": 33,
            }
        }
    });
    let (status, mcp) = post(
        "/mcp",
        mcp_body,
        &[
            ("mcp-protocol-version", rsim_mcp::server::MODERN),
            ("mcp-method", "tools/call"),
            ("mcp-name", "sweep"),
        ],
    );
    assert_eq!(status, 200, "{mcp}");
    assert_eq!(mcp["result"]["isError"], true, "{mcp}");
    let msg = mcp["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(msg.contains("32"), "{msg}");
}

#[test]
#[ignore = "slow-e2e"]
#[allow(clippy::disallowed_methods)]
fn rest_blast_radius_and_sweep_run_on_named_and_unnamed_scenarios() {
    let data = seed_demo("rest");
    let scen_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-blast-rest-scenarios");
    let _ = std::fs::remove_dir_all(&scen_dir);
    std::fs::create_dir_all(&scen_dir).unwrap();
    let named = Scenarios::open(&scen_dir.display().to_string(), Some(&data)).unwrap();
    let state = State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(data),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
    .with_scenarios(named);

    // Resolve base snapshot ID.
    let created = expect(
        send(
            &state,
            "POST",
            "/v1/scenarios",
            Some(&json!({"name": "uplink"})),
        ),
        201,
    );
    let base = created["base"].as_str().unwrap().to_string();

    // Add a layer that adds a second trunk to par-acc4.
    let port_edit = |device: &str, port: &str, far: &str| {
        json!({
            "kind": "merge-snippet",
            "device": device,
            "section": "config",
            "text": format!(
                "interface {port}\n description {far}\n switchport trunk allowed vlan 99,110,120\n switchport mode trunk\n"
            )
        })
    };
    let updated = expect(
        send(
            &state,
            "POST",
            "/v1/scenarios/uplink/layers",
            Some(&json!({
                "title": "Second trunk",
                "enabled": true,
                "edits": [
                    port_edit("par-core1", "TenGigabitEthernet1/0/14", "par-acc4"),
                    port_edit("par-acc4", "TenGigabitEthernet1/1/3", "par-core1"),
                    {"kind": "state", "text": "link-add par-acc4:TenGigabitEthernet1/1/3 par-core1:TenGigabitEthernet1/0/14"}
                ]
            })),
        ),
        201,
    );
    let scen_twin = updated["twin"]["id"].as_str().unwrap().to_string();

    let query_body = json!({
        "source.ip": "10.22.110.21,10.22.110.32/31",
        "destination.ip": "10.11.10.11",
        "network.transport": "tcp",
        "destination.port": "443",
    });

    // Blast radius on the named scenario compares against base by default.
    let br = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{scen_twin}/blast-radius"),
            Some(&query_body),
        ),
        200,
    );
    assert_eq!(br["kind"], "blast_radius");
    assert_eq!(br["twin"]["id"], scen_twin);
    assert_eq!(br["against"]["id"], base);
    assert_eq!(br["changed_total"], 0);
    assert_eq!(br["symmetry"]["before"], "symmetric");
    assert_eq!(br["symmetry"]["after"], "symmetric");

    // Blast radius on an unnamed link-down scenario reports the affected hosts.
    let br_down = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{base}/blast-radius?down=par-acc4:TenGigabitEthernet1/1/1"),
            Some(&query_body),
        ),
        200,
    );
    assert_eq!(br_down["against"]["id"], base);
    assert_eq!(br_down["changed_total"], 1);
    assert_eq!(br_down["paths"]["counts"]["changed"], 2);
    assert_eq!(br_down["paths"]["counts"]["removed"], 6);

    // Base twin with no layer and no against is rejected.
    let no_layer = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{base}/blast-radius"),
            Some(&query_body),
        ),
        422,
    );
    assert_eq!(no_layer["code"], "invalid_query");

    // Non-object JSON body is rejected with 400.
    let bad_body = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{scen_twin}/blast-radius"),
            Some(&json!([1, 2])),
        ),
        400,
    );
    assert_eq!(bad_body["code"], "invalid_body");

    // Sweep on the named scenario includes the added trunk (80 links total, 3 on par-acc4).
    let mut sweep_body = query_body.clone();
    sweep_body["devices"] = json!(["par-acc4"]);
    let sw = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{scen_twin}/sweep"),
            Some(&sweep_body),
        ),
        200,
    );
    assert_eq!(sw["kind"], "sweep");
    assert_eq!(sw["twin"]["id"], scen_twin);
    assert_eq!(sw["links_total"], 80);
    let members = sw["members"].as_array().unwrap();
    assert_eq!(members.len(), 3);
    assert_eq!(members[0]["result"], "changed");
    assert_eq!(members[1]["result"], "same");
    assert_eq!(members[2]["result"], "same");

    // Sweep on the base snapshot has 79 links total and 2 on par-acc4.
    let sw_base = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{base}/sweep"),
            Some(&sweep_body),
        ),
        200,
    );
    assert_eq!(sw_base["links_total"], 79);
    assert_eq!(sw_base["members"].as_array().unwrap().len(), 2);

    // Sweep on a built-in topology is refused.
    let sw_builtin = expect(
        send(
            &state,
            "POST",
            "/v1/twins/builtin.mini-enterprise/sweep",
            Some(&query_body),
        ),
        422,
    );
    assert_eq!(sw_builtin["code"], "invalid_query");
}
