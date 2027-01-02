//! The routes of the config sections and of the config text of a device, on
//! the fixture store, on the OSPF triangle and on stores of one device. The
//! test with a database needs `RSIM_TEST_DATABASE_URL`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsim_api::auth::Prefix;
use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_api::inventory::InventoryHandle;
use rsim_store::{Class, DeviceUpdate, Format, SectionEntry, SectionStatus, Store};
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

const PORT: u16 = 8787;
const HOST: &str = "127.0.0.1:8787";
const ORIGIN: &str = "http://127.0.0.1:8787";
const PASSWORD: &str = "a long test password";

fn settings(store: &Path) -> Settings {
    Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(store.display().to_string()),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    }
}

fn state(store: &Path) -> State {
    State::new(settings(store))
}

fn req(method: &str, path: &str) -> Request {
    let (path, q) = path.split_once('?').unwrap_or((path, ""));
    let mut headers = BTreeMap::from([("host".to_string(), HOST.to_string())]);
    if method != "GET" {
        headers.insert("origin".into(), ORIGIN.into());
    }
    Request {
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
        headers,
        body: Vec::new(),
        peer: Some([127, 0, 0, 1].into()),
    }
}

fn get(s: &State, path: &str) -> Response {
    handle(s, &req("GET", path))
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("{e}: {:?}", String::from_utf8_lossy(&r.body)))
}

/// The identifier of the snapshot twin of the store of a server.
fn twin(r: &Response) -> String {
    assert_eq!(r.status, 307);
    r.header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

fn tmp(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

#[allow(clippy::disallowed_methods)]
fn fixture_dir(name: &str) -> PathBuf {
    let dir = tmp(name);
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write(&dir);
    dir
}

#[allow(clippy::disallowed_methods)]
fn open(dir: &Path) -> Store {
    let keys = fixture_store::keys(dir);
    Store::open_read(dir.join("store"), keys).unwrap()
}

/// The file name of a section of the newest snapshot of a data folder.
fn file_of(dir: &Path, device: &str, section: &str) -> String {
    let snap = open(dir).latest().unwrap().unwrap();
    let blob = snap.devices[device].section(section).unwrap().blob.unwrap();
    format!("{device}/{section}@{}", &blob.to_string()[..12])
}

/// The lines of the canonical form of a section of the newest snapshot of a
/// data folder.
fn stored_lines(dir: &Path, device: &str, section: &str) -> Vec<String> {
    let store = open(dir);
    let snap = store.latest().unwrap().unwrap();
    let entry = snap.devices[device].section(section).unwrap();
    let bytes = store.read_blob(&entry.blob.unwrap()).unwrap();
    canonical_lines(entry.format, &bytes)
}

fn canonical_lines(format: Format, bytes: &[u8]) -> Vec<String> {
    let c = rsim_store::canonical(format, bytes).unwrap();
    String::from_utf8(c)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The lines of a config section, from the pages of `size` lines that
/// `ask` gives for a path.
fn pages(
    ask: &dyn Fn(&str) -> Response,
    id: &str,
    device: &str,
    section: &str,
    size: u64,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut next = Some(1);
    while let Some(first) = next {
        let last = first + size - 1;
        let path =
            format!("/v1/twins/{id}/config?device={device}&section={section}&lines={first}-{last}");
        let r = ask(&path);
        assert_eq!(
            r.status,
            200,
            "{path}: {}",
            String::from_utf8_lossy(&r.body)
        );
        let v = json(&r);
        let c = &v["config"];
        assert_eq!(c["first_line"], first, "{path}");
        assert_eq!(c["last_line"], last, "{path}");
        let lines = c["lines"].as_array().unwrap();
        assert!(lines.len() as u64 <= size, "{path}");
        for l in lines {
            assert_eq!(l["number"], out.len() as u64 + 1, "{path}");
            out.push(l["text"].as_str().unwrap().to_string());
        }
        assert!(
            c["total_lines"].as_u64().unwrap() >= out.len() as u64,
            "{path}"
        );
        next = c["next_line"].as_u64();
        let total = c["total_lines"].as_u64().unwrap();
        assert_eq!(next, (last < total).then_some(last + 1), "{path}");
        assert!(
            next.is_none_or(|n| n > first && n == out.len() as u64 + 1),
            "{path}"
        );
    }
    out
}

/// A data folder with one device that has the section `config`.
#[allow(clippy::disallowed_methods)]
pub(super) fn one_device_store(
    dir: &Path,
    device: &str,
    vendor: &str,
    format: Format,
    bytes: &[u8],
) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let store = Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap();
    let blob = store.put_blob(bytes).unwrap();
    let mut c = store.begin(1).unwrap();
    c.add(DeviceUpdate {
        device: device.into(),
        vendor: vendor.into(),
        collected_at: 1,
        sections: vec![SectionEntry {
            name: "config".into(),
            command: "config".into(),
            class: Class::Configuration,
            format,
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
fn nxos_ospfv3_esp_keys_are_absent_from_served_spans() {
    let dir = tmp("rsim-api-nxos-esp");
    let config = b"hostname leaf1\ninterface Ethernet1/3\n  no switchport\n  no shutdown\n  ip address 192.0.2.249/30\n  ospfv3 encryption ipsec spi 444 esp aes 128 FAKEESP authentication null\n";
    one_device_store(&dir, "leaf1", "nxos", Format::Text, config);
    let s = state(&dir);
    let id = twin(&get(&s, "/v1/twins/store"));
    let file = file_of(&dir, "leaf1", "config");
    let r = get(&s, &format!("/v1/twins/{id}/sources?file={file}&lines=6-6"));
    assert_eq!(r.status, 200);
    assert!(!String::from_utf8_lossy(&r.body).contains("FAKEESP"));
    let v = json(&r);
    assert_eq!(
        v["source"]["lines"][0]["text"],
        "  ospfv3 encryption ipsec spi 444 esp aes 128 <secret>"
    );
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_pages_of_an_nxos_config_join_to_the_whole_text() {
    let dir = tmp("rsim-api-config-pages");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle(&dir);
    let s = state(&dir);
    let id = twin(&get(&s, "/v1/twins/store"));
    let want = canonical_lines(
        Format::Text,
        fixture_store::triangle_config("r1").as_bytes(),
    );
    assert!(want.len() > 7, "{}", want.len());
    let ask = |path: &str| get(&s, path);
    assert_eq!(pages(&ask, &id, "r1", "config", 7), want);

    // A request with no section and no line range gives the section config
    // from line 1.
    let path = format!("/v1/twins/{id}/config?device=r1");
    let r = get(&s, &path);
    assert_eq!(r.status, 200);
    assert_eq!(get(&s, &path).body, r.body);
    assert_eq!(r.header("cache-control"), Some("private, no-store"));
    assert!(r.header("etag").is_none());
    let v = json(&r);
    assert_eq!(v["kind"], "config_text");
    assert_eq!(v["twin"]["id"], id.as_str());
    let c = &v["config"];
    assert_eq!(c["device"], "r1");
    assert_eq!(c["section"], "config");
    assert_eq!(c["format"], "text");
    assert_eq!(c["file"], file_of(&dir, "r1", "config"));
    assert_eq!(c["total_lines"], want.len());
    assert_eq!(c["first_line"], 1);
    assert_eq!(c["last_line"], 2000);
    assert_eq!(c["lines"].as_array().unwrap().len(), want.len());
    assert_eq!(c["next_line"], Value::Null);

    // Cross the default page boundary with a real 2001-line section.
    let large_dir = tmp("rsim-api-config-continuation");
    let mut expected = vec!["hostname r1".to_string()];
    expected.extend((2..=2001).map(|n| format!("! line {n}")));
    one_device_store(
        &large_dir,
        "r1",
        "nxos",
        Format::Text,
        expected.join("\n").as_bytes(),
    );
    let large = state(&large_dir);
    let large_id = twin(&get(&large, "/v1/twins/store"));
    let large_path = format!("/v1/twins/{large_id}/config?device=r1");
    let default = get(&large, &large_path);
    assert_eq!(default.status, 200);
    let first = &json(&default)["config"];
    assert_eq!(first["total_lines"], 2001);
    assert_eq!(first["next_line"], 2001);
    let rows = first["lines"].as_array().unwrap();
    assert_eq!(rows.len(), 2000);
    for (i, line) in rows.iter().enumerate() {
        assert_eq!(*line, json!({"number":i+1,"text":expected[i]}));
    }
    assert_eq!(
        pages(&|p| get(&large, p), &large_id, "r1", "config", 2000),
        expected
    );
    let eof = get(&large, &format!("{large_path}&lines=2002-2002"));
    assert_eq!(eof.status, 200);
    let page = &json(&eof)["config"];
    assert_eq!(page["lines"], json!([]));
    assert_eq!(page["next_line"], Value::Null);

    // A range after the last line gives no line.
    let after = want.len() + 1;
    let v = json(&get(&s, &format!("{path}&lines={after}-{}", after + 5)));
    assert_eq!(v["config"]["lines"], json!([]));
    assert_eq!(v["config"]["next_line"], Value::Null);
    assert_eq!(v["config"]["total_lines"], want.len());

    let v = json(&get(
        &s,
        &format!("/v1/twins/{id}/config/sections?device=r1"),
    ));
    assert_eq!(v["kind"], "config_sections");
    assert_eq!(v["device"], "r1");
    assert_eq!(
        v["sections"],
        json!([{
            "section": "config",
            "file": file_of(&dir, "r1", "config"),
            "format": "text",
            "lines": want.len()
        }])
    );
}

#[test]
fn a_secret_is_in_clear_in_the_config_text_and_masked_in_the_source_lines() {
    let dir = fixture_dir("rsim-api-config-clear");
    let s = state(&dir);
    let id = twin(&get(&s, "/v1/twins/store"));
    let ask = |path: &str| get(&s, path);
    let clear = pages(&ask, &id, "r1", "config", 2000);
    assert_eq!(clear, stored_lines(&dir, "r1", "config"));
    assert!(clear.iter().any(|l| l.contains("FAKEVYOSPASSWORD")));
    let file = file_of(&dir, "r1", "config");
    let (mut same, mut masked) = (0, 0);
    let mut first = 1;
    while first <= clear.len() {
        let last = (first + 199).min(clear.len());
        let r = get(
            &s,
            &format!("/v1/twins/{id}/sources?file={file}&lines={first}-{last}"),
        );
        assert_eq!(r.status, 200, "{first}-{last}");
        assert_eq!(
            json(&r)["source"],
            super::sources::vyos_page(&file, first, last),
            "{first}-{last}"
        );
        first = last + 1;
        for l in json(&r)["source"]["lines"].as_array().unwrap() {
            let n = l["number"].as_u64().unwrap() as usize;
            let text = l["text"].as_str().unwrap();
            assert!(!text.contains("FAKEVYOSPASSWORD"), "line {n}");
            if text.contains("<secret>") {
                assert_ne!(clear[n - 1], text, "line {n}");
                masked += 1;
            } else {
                assert_eq!(clear[n - 1], text, "line {n}");
                same += 1;
            }
        }
    }
    assert!(
        same > 0 && masked == 4,
        "{same} equal lines, {masked} masked lines"
    );
}

#[test]
fn a_line_outside_each_source_span_is_in_the_config_text() {
    let dir = tmp("rsim-api-config-outside");
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsim-ingest/tests/fixtures/vyos/r1-config.json");
    let mut config: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    config["container"] = json!({"name": {"app": {
        "image": "registry.example/app:1",
        "label": {"traefik.example.users": {"value": "admin:$apr1$FAKESALT$FAKEHASH"}}
    }}});
    let bytes = config.to_string().into_bytes();
    one_device_store(&dir, "r1", "vyos", Format::Json, &bytes);
    let lines = canonical_lines(Format::Json, &bytes);
    let at = lines.iter().position(|l| l.contains("FAKEHASH")).unwrap() + 1;
    assert!(at < lines.len());
    let s = state(&dir);
    let id = twin(&get(&s, "/v1/twins/store"));
    let file = file_of(&dir, "r1", "config");
    let r = get(
        &s,
        &format!("/v1/twins/{id}/sources?file={file}&lines={at}"),
    );
    assert_eq!(r.status, 403);
    assert_eq!(json(&r)["code"], "not_a_source_span");
    assert!(!String::from_utf8_lossy(&r.body).contains("FAKEHASH"));
    let v = json(&get(
        &s,
        &format!("/v1/twins/{id}/config?device=r1&lines={at}"),
    ));
    assert_eq!(v["config"]["format"], "json");
    assert_eq!(
        v["config"]["lines"],
        json!([{"number": at, "text": lines[at - 1]}])
    );
    assert_eq!(v["config"]["next_line"], at + 1);
}

#[test]
fn the_sections_of_a_unifi_site_are_the_sections_that_the_lowering_reads() {
    let dir = fixture_dir("rsim-api-config-unifi");
    let s = state(&dir);
    let id = twin(&get(&s, "/v1/twins/store"));
    let v = json(&get(
        &s,
        &format!("/v1/twins/{id}/config/sections?device=site1"),
    ));
    assert_eq!(v["device"], "site1");
    let sections = v["sections"].as_array().unwrap();
    let names: Vec<&str> = sections
        .iter()
        .map(|x| x["section"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["clients", "devices", "networks", "port_profiles", "wlans"]
    );
    let ask = |path: &str| get(&s, path);
    for x in sections {
        let name = x["section"].as_str().unwrap();
        let want = stored_lines(&dir, "site1", name);
        assert_eq!(x["format"], "json", "{name}");
        assert_eq!(x["file"], file_of(&dir, "site1", name), "{name}");
        assert_eq!(x["lines"], want.len(), "{name}");
        assert_eq!(pages(&ask, &id, "site1", name, 150), want, "{name}");
    }

    // A device of the twin gives the sections of its store device.
    let w = json(&get(
        &s,
        &format!("/v1/twins/{id}/config/sections?device=sw1"),
    ));
    assert_eq!(w["device"], "sw1");
    assert_eq!(w["sections"], v["sections"]);
    let a = json(&get(
        &s,
        &format!("/v1/twins/{id}/config?device=sw1&section=networks&lines=1-5"),
    ));
    let b = json(&get(
        &s,
        &format!("/v1/twins/{id}/config?device=site1&section=networks&lines=1-5"),
    ));
    assert_eq!(a["config"]["device"], "sw1");
    assert_eq!(a["config"]["file"], b["config"]["file"]);
    assert_eq!(a["config"]["lines"], b["config"]["lines"]);

    // A UniFi site has no section config, and the section version of the
    // router is not a config section.
    for (device, section) in [("site1", "config"), ("r1", "version")] {
        let r = get(
            &s,
            &format!("/v1/twins/{id}/config?device={device}&section={section}"),
        );
        assert_eq!(r.status, 404, "{device} {section}");
        assert_eq!(json(&r)["code"], "no_source_text", "{device} {section}");
    }
}

#[test]
fn a_request_that_names_no_config_section_is_refused() {
    let dir = fixture_dir("rsim-api-config-refused");
    let s = state(&dir);
    let id = twin(&get(&s, "/v1/twins/store"));
    for path in ["config", "config/sections"] {
        let r = get(&s, &format!("/v1/twins/{id}/{path}"));
        assert_eq!(r.status, 422, "{path}");
        assert_eq!(json(&r)["code"], "invalid_query", "{path}");
        let r = get(&s, &format!("/v1/twins/{id}/{path}?device=r9"));
        assert_eq!(r.status, 404, "{path}");
        assert_eq!(json(&r)["code"], "no_source_text", "{path}");
        let r = get(
            &s,
            &format!("/v1/twins/builtin.leaf-spine/{path}?device=leaf1"),
        );
        assert_eq!(r.status, 404, "{path}");
        assert_eq!(json(&r)["code"], "no_source_text", "{path}");
        let r = get(&s, &format!("/v1/twins/{id}/{path}?device=r1&down=r1:eth0"));
        assert_eq!(r.status, 422, "{path}");
        assert_eq!(json(&r)["code"], "invalid_query", "{path}");
    }
    for lines in ["0-3", "9-3", "a-b"] {
        let r = get(
            &s,
            &format!("/v1/twins/{id}/config?device=r1&lines={lines}"),
        );
        assert_eq!(r.status, 422, "{lines}");
        assert_eq!(json(&r)["code"], "invalid_query", "{lines}");
    }
}

#[test]
fn a_device_of_a_vendor_with_no_config_section_gives_no_text() {
    let dir = tmp("rsim-api-config-vendor");
    one_device_store(
        &dir,
        "fw1",
        "fortios",
        Format::Text,
        b"config system admin\n  set password FAKEPASSWORD\nend\n",
    );
    let s = state(&dir);
    let id = twin(&get(&s, "/v1/twins/store"));
    let v = json(&get(
        &s,
        &format!("/v1/twins/{id}/config/sections?device=fw1"),
    ));
    assert_eq!(v["sections"], json!([]));
    let r = get(&s, &format!("/v1/twins/{id}/config?device=fw1"));
    assert_eq!(r.status, 404);
    assert_eq!(json(&r)["code"], "no_source_text");
    assert!(!String::from_utf8_lossy(&r.body).contains("FAKEPASSWORD"));
}

#[test]
fn the_library_gives_the_config_objects_of_the_routes() {
    let dir = fixture_dir("rsim-api-config-library");
    let s = state(&dir);
    let id = twin(&get(&s, "/v1/twins/store"));
    let loaded = rsim_cli::commands::load(&format!("store:{}", dir.display())).unwrap();
    let text = rsim_cli::config::text("store", &loaded, "r1", "config", 3, 40).unwrap();
    let r = get(&s, &format!("/v1/twins/{id}/config?device=r1&lines=3-40"));
    assert_eq!(
        String::from_utf8(r.body).unwrap(),
        rsim_cli::json::to_text(&text, false)
    );
    let sections = rsim_cli::config::sections("store", &loaded, "site1").unwrap();
    let r = get(&s, &format!("/v1/twins/{id}/config/sections?device=site1"));
    assert_eq!(
        String::from_utf8(r.body).unwrap(),
        rsim_cli::json::to_text(&sections, false)
    );
}

fn with_body(mut r: Request, v: Value) -> Request {
    r.headers
        .insert("content-type".into(), "application/json".into());
    r.body = v.to_string().into_bytes();
    r
}

fn bearer(mut r: Request, token: &str) -> Request {
    r.headers.remove("origin");
    r.headers
        .insert("authorization".into(), format!("Bearer {token}"));
    r
}

/// A token of the first admin of a server with the scopes.
fn new_token(s: &State, cookie: &str, name: &str, scopes: &[&str]) -> String {
    let mut r = with_body(
        req("POST", "/v1/auth/tokens"),
        json!({"name": name, "scopes": scopes}),
    );
    r.headers.insert("cookie".into(), cookie.into());
    let r = handle(s, &r);
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    json(&r)["token"].as_str().unwrap().to_string()
}

#[test]
fn a_user_with_no_scope_of_the_config_text_gets_no_config() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    if std::env::var_os(rsim_inventory::TEST_URL_VAR).is_none() {
        eprintln!("skipped api_config_scope without RSIM_TEST_DATABASE_URL");
        return;
    }
    let db = rt
        .block_on(rsim_inventory::test_database("api_config_scope"))
        .expect("configured test database");
    let dir = fixture_dir("rsim-api-config-scope");
    let key = rsim_inventory::SecretKey::parse(&"ab".repeat(32)).unwrap();
    let s = State::new(Settings {
        public_origins: vec!["https://rsim.example.net".into()],
        trusted_proxies: vec![Prefix::parse("10.42.0.0/16").unwrap()],
        ..settings(&dir)
    })
    .with_inventory(InventoryHandle::new(Arc::new(db), rt.handle().clone()).with_secret_key(key));
    let r = handle(
        &s,
        &with_body(
            req("POST", "/v1/auth/setup"),
            json!({"name": "admin", "password": PASSWORD}),
        ),
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    let cookie = r
        .header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let other = new_token(
        &s,
        &cookie,
        "other",
        &["rsim.twin.sources", "rsim.twin.tables", "rsim.twin.query"],
    );
    let own = new_token(&s, &cookie, "config", &["rsim.twin.config"]);
    let with = |token: &str, path: &str| handle(&s, &bearer(req("GET", path), token));
    let id = twin(&with(own.as_str(), "/v1/twins/store"));
    for path in [
        format!("/v1/twins/{id}/config?device=r1"),
        format!("/v1/twins/{id}/config/sections?device=r1"),
    ] {
        let r = with(other.as_str(), &path);
        assert_eq!(r.status, 403, "{path}");
        let v = json(&r);
        assert_eq!(v["code"], "forbidden", "{path}");
        assert_eq!(v["detail"], "this route needs the scope rsim.twin.config");
        assert!(v.get("config").is_none() && v.get("sections").is_none());
        assert!(!String::from_utf8_lossy(&r.body).contains("FAKEVYOSPASSWORD"));
        let allowed = with(own.as_str(), &path);
        assert_eq!(allowed.status, 200, "{path}");
        let a = json(&allowed);
        assert_eq!(a["twin"]["id"], id);
        if path.contains("/sections?") {
            assert_eq!(
                a["sections"],
                json!([{"section":"config","file":file_of(&dir,"r1","config"),"format":"json","lines":505}])
            );
        } else {
            assert_eq!(a["config"]["device"], "r1");
            assert!(String::from_utf8_lossy(&allowed.body).contains("FAKEVYOSPASSWORD"));
        }
    }
    let ask = |path: &str| with(own.as_str(), path);
    let clear = pages(&ask, &id, "r1", "config", 2000);
    assert!(clear.iter().any(|l| l.contains("FAKEVYOSPASSWORD")));

    // The scope of the config text gives no source lines.
    let file = file_of(&dir, "r1", "config");
    let r = with(
        own.as_str(),
        &format!("/v1/twins/{id}/sources?file={file}&lines=1-2"),
    );
    assert_eq!(r.status, 403);
    assert_eq!(json(&r)["code"], "forbidden");
}
