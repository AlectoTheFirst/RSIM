//! The Git sources of the REST API against a GitHub mock on a loopback
//! port: the read of a branch and of its pull requests, the ETag, the sync
//! of the scenarios and the suites, the webhook signature, the rebase onto
//! a newer snapshot and the secrets. The tests that write the inventory
//! database need `RSIM_TEST_DATABASE_URL`.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aws_lc_rs::hmac;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_api::inventory::InventoryHandle;
use rsim_cli::scenarios::Scenarios;
use rsim_contract::twin::snapshot_name;
use rsim_inventory::GithubSource;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use rsim_test_support::fixture_store;

const PORT: u16 = 8789;
const HOST: &str = "127.0.0.1:8789";
const ORIGIN: &str = "http://127.0.0.1:8789";
const PASSWORD: &str = "a long test password";
const TOKEN: &str = "test-token-0001";
const HOOK: &str = "test-hook-secret";
const REPO: &str = "example/network";

// ---------------------------------------------------------------------------
// GitHub mock
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct MockPull {
    number: u64,
    head_ref: String,
    head_sha: String,
    author: String,
    /// path, status and text
    files: Vec<(String, String, String)>,
}

#[derive(Default)]
struct Repo {
    sha: String,
    etag: String,
    author: String,
    /// The files of the branch: path and text.
    files: BTreeMap<String, String>,
    pulls: Vec<MockPull>,
    failures: BTreeMap<String, u16>,
    /// path and query, If-None-Match, Authorization, status
    log: Vec<(String, Option<String>, Option<String>, u16)>,
}

impl Repo {
    fn commit(&mut self, sha: &str) {
        self.sha = sha.into();
        self.etag = format!("\"etag-{sha}\"");
    }
}

fn reply(status: u16, headers: &[(&str, String)], body: Vec<u8>) -> hyper::Response<Full<Bytes>> {
    let mut b = hyper::Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(*k, v);
    }
    b.body(Full::new(Bytes::from(body))).unwrap()
}

fn serve(repo: &Mutex<Repo>, req: &hyper::Request<Incoming>) -> hyper::Response<Full<Bytes>> {
    let mut r = repo.lock().unwrap();
    let header = |n: &str| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or_default().to_string();
    let reference = query
        .split('&')
        .find_map(|p| p.strip_prefix("ref="))
        .unwrap_or_default()
        .to_string();
    let raw = header("accept").as_deref() == Some("application/vnd.github.raw+json");
    let prefix = format!("/repos/{REPO}/");
    let rest = path.strip_prefix(&prefix).unwrap_or_default().to_string();
    let json = |v: Value| (200, Vec::new(), v.to_string().into_bytes());
    let request = if query.is_empty() {
        rest.clone()
    } else {
        format!("{rest}?{query}")
    };
    let (status, headers, body): (u16, Vec<(&str, String)>, Vec<u8>) =
        if let Some(status) = r.failures.get(&request) {
            (*status, Vec::new(), b"{}".to_vec())
        } else if rest == "commits/main" {
            if header("if-none-match").as_deref() == Some(r.etag.as_str()) {
                (304, vec![("etag", r.etag.clone())], Vec::new())
            } else {
                let v = json!({"sha": r.sha, "author": {"login": r.author}});
                (
                    200,
                    vec![("etag", r.etag.clone())],
                    v.to_string().into_bytes(),
                )
            }
        } else if rest == "contents" {
            let folders: std::collections::BTreeSet<_> = r
                .files
                .keys()
                .filter_map(|path| path.split_once('/').map(|(dir, _)| dir))
                .collect();
            json(Value::Array(
                folders
                    .iter()
                    .map(|name| json!({"name": name, "type":"dir"}))
                    .collect(),
            ))
        } else if let Some(p) = rest.strip_prefix("contents/") {
            let files: BTreeMap<String, String> = if reference == r.sha {
                r.files.clone()
            } else {
                r.pulls
                    .iter()
                    .find(|x| x.head_sha == reference)
                    .map(|x| {
                        let mut f = r.files.clone();
                        for (path, status, text) in &x.files {
                            if status == "removed" {
                                f.remove(path);
                            } else {
                                f.insert(path.clone(), text.clone());
                            }
                        }
                        f
                    })
                    .unwrap_or_default()
            };
            if raw {
                match files.get(p) {
                    Some(t) => (200, Vec::new(), t.clone().into_bytes()),
                    None => (404, Vec::new(), b"{}".to_vec()),
                }
            } else {
                let items: Vec<Value> = files
                    .iter()
                    .filter_map(|(path, text)| {
                        let name = path.strip_prefix(&format!("{p}/"))?;
                        (!name.contains('/')).then(
                        || json!({"name": name, "path": path, "type": "file", "size": text.len()}),
                    )
                    })
                    .collect();
                if items.is_empty() {
                    (404, Vec::new(), b"{}".to_vec())
                } else {
                    json(Value::Array(items))
                }
            }
        } else if rest == "pulls" {
            let list: Vec<Value> = r
                .pulls
                .iter()
                .map(|p| {
                    json!({
                        "number": p.number,
                        "html_url": format!("https://github.example.com/{REPO}/pull/{}", p.number),
                        "head": {"ref": p.head_ref, "sha": p.head_sha},
                        "base": {"ref": "main"},
                        "user": {"login": p.author}
                    })
                })
                .collect();
            json(Value::Array(list))
        } else if let Some(n) = rest
            .strip_prefix("pulls/")
            .and_then(|x| x.strip_suffix("/files"))
        {
            match r.pulls.iter().find(|p| p.number.to_string() == n) {
                Some(p) => json(Value::Array(
                    p.files
                        .iter()
                        .skip(
                            100 * (query
                                .rsplit("&page=")
                                .next()
                                .unwrap()
                                .parse::<usize>()
                                .unwrap()
                                - 1),
                        )
                        .take(100)
                        .map(|(f, s, _)| json!({"filename": f, "status": s}))
                        .collect(),
                )),
                None => (404, Vec::new(), b"{}".to_vec()),
            }
        } else {
            (404, Vec::new(), b"{}".to_vec())
        };

    r.log.push((
        request,
        header("if-none-match"),
        header("authorization"),
        status,
    ));
    reply(status, &headers, body)
}

async fn start_mock(repo: Arc<Mutex<Repo>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let repo = Arc::clone(&repo);
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<Incoming>| {
                    let repo = Arc::clone(&repo);
                    async move { Ok::<_, Infallible>(serve(&repo, &req)) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

fn spec(name: &str, layer: &str) -> String {
    json!({
        "rsim_scenario_spec": 1,
        "name": name,
        "description": "from git",
        "layers": [{"title": "link", "edits": [{"kind": "state", "text": layer}]}]
    })
    .to_string()
}

fn suite(name: &str) -> String {
    json!({"rsim_suite": 1, "name": name, "assertions": []}).to_string()
}

fn repo() -> Repo {
    let mut r = Repo {
        author: "ann".into(),
        ..Repo::default()
    };
    r.commit("1111111111111111111111111111111111111111");
    r.files.insert(
        "scenarios/wan1.json".into(),
        spec("wan1", "link-down r1:Ethernet1/1"),
    );
    // A state layer with a macro is not valid.
    r.files
        .insert("scenarios/bad.json".into(), spec("bad", "drain-device r1"));
    r.files.insert("suites/edge.json".into(), suite("edge"));
    r.files.insert("README.md".into(), "text".into());
    r
}

fn source(api_base: &str) -> GithubSource {
    GithubSource {
        slug: "infra".into(),
        repo: REPO.into(),
        branch: "main".into(),
        scenarios_path: "scenarios".into(),
        suites_path: "suites".into(),
        include_prs: true,
        api_base: api_base.into(),
        ca_pem: None,
        poll_seconds: 0,
        has_token: true,
        has_webhook_secret: false,
        etag: None,
        last_synced_at: None,
        last_sha: None,
        last_error: None,
    }
}

#[test]
fn the_read_of_a_source_follows_the_etag_and_the_pull_requests() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mut mock = repo();
    mock.files.insert(
        "scenarios/huge.json".into(),
        "x".repeat(rsim_api::github::MAX_FILE_BYTES + 1),
    );
    mock.files
        .insert("scenarios/Not A Name.json".into(), "{}".into());
    mock.pulls.push(MockPull {
        number: 7,
        head_ref: "change-wan1".into(),
        head_sha: "7777777777777777777777777777777777777777".into(),
        author: "bob".into(),
        files: vec![
            (
                "scenarios/wan1.json".into(),
                "modified".into(),
                spec("wan1", "link-down r1:Ethernet1/2"),
            ),
            ("scenarios/old.json".into(), "removed".into(), String::new()),
            ("docs/x.json".into(), "added".into(), "{}".into()),
        ],
    });
    let repo = Arc::new(Mutex::new(mock));
    let base = rt.block_on(start_mock(Arc::clone(&repo)));
    let mut src = source(&base);
    let known = BTreeMap::new();
    let r = rt.block_on(rsim_api::github::read_source(
        &src,
        Some(TOKEN.into()),
        true,
        &known,
    ));
    let b = r.branch.clone().unwrap();
    assert_eq!(b.sha, "1111111111111111111111111111111111111111");
    assert_eq!(b.author, "github:ann");
    let scenarios = b.scenarios.unwrap();
    assert_eq!(scenarios.stems, ["bad", "huge", "wan1"]);
    let texts: Vec<(&str, bool)> = scenarios
        .files
        .iter()
        .map(|f| (f.stem.as_str(), f.text.is_ok()))
        .collect();
    assert_eq!(texts, [("bad", true), ("huge", false), ("wan1", true)]);
    assert!(!scenarios.failed);
    assert_eq!(b.suites.unwrap().stems, ["edge"]);
    assert_eq!(r.errors.len(), 1, "{:?}", r.errors);
    assert!(r.errors[0].contains("Not A Name.json"), "{:?}", r.errors);
    let pulls = r.pulls.unwrap();
    assert!(pulls.complete);
    let p = &pulls.pulls[0];
    assert_eq!((p.number, p.author.as_str()), (7, "github:bob"));
    let files = p.files.as_ref().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "scenarios/wan1.json");
    assert!(files[0].text.as_ref().unwrap().contains("Ethernet1/2"));
    {
        let log = &repo.lock().unwrap().log;
        assert!(
            log.iter()
                .all(|l| l.2.as_deref() == Some(&format!("Bearer {TOKEN}")[..])),
            "{log:?}"
        );
    }

    // The ETag of the commit skips the branch, and a known head commit
    // skips the files of its pull request.
    src.etag = b.etag.clone();
    let known = BTreeMap::from([(7, p.head_sha.clone())]);
    let again = rt.block_on(rsim_api::github::read_source(&src, None, true, &known));
    assert_eq!(again.branch, None);
    assert_eq!(again.pulls.unwrap().pulls[0].files, None);
    let before = {
        let log = &repo.lock().unwrap().log;
        let last_commit = log.iter().rev().find(|l| l.0 == "commits/main").unwrap();
        assert_eq!(last_commit.3, 304);
        assert_eq!(last_commit.2, None);
        log.len()
    };

    // Outside test mode a plain HTTP API base is refused before a request.
    let refused = rt.block_on(rsim_api::github::read_source(&src, None, false, &known));
    assert!(refused.branch.is_none());
    assert!(
        refused.errors[0].contains("not https"),
        "{:?}",
        refused.errors
    );
    assert_eq!(repo.lock().unwrap().log.len(), before);
}

// ---------------------------------------------------------------------------
// Sync against the inventory database
// ---------------------------------------------------------------------------

#[allow(clippy::disallowed_methods)]
fn data(tag: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-github-{tag}"));
    let _ = std::fs::remove_dir_all(&root);
    let data = root.join("data");
    fixture_store::write_triangle(&data);
    data
}

fn settings(data: &Path) -> Settings {
    Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(data.display().to_string()),
        allow_origins: Vec::new(),
        max_body: 256 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    }
}

fn with_db(name: &str, data: &Path, key: bool) -> Option<(State, tokio::runtime::Runtime)> {
    with_database(name, data, key).map(|(s, rt, _)| (s, rt))
}

fn with_database(
    name: &str,
    data: &Path,
    key: bool,
) -> Option<(State, tokio::runtime::Runtime, Arc<rsim_inventory::Db>)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let db = Arc::new(rt.block_on(rsim_inventory::test_database(name))?);
    let scenarios = rsim_api::whatif_store::PgScenarioStore::new(&db, rt.handle().clone());
    let suites = rsim_api::whatif_store::PgSuiteStore::new(&db, rt.handle().clone());
    let mut inv = InventoryHandle::new(db.clone(), rt.handle().clone());
    if key {
        inv = inv.with_secret_key(rsim_inventory::SecretKey::parse(&"cd".repeat(32)).unwrap());
    }
    let s = State::new(settings(data))
        .with_inventory(inv)
        .with_scenarios(Scenarios::with_store(Arc::new(scenarios)))
        .with_suites(rsim_cli::suites::Suites::with_store(Arc::new(suites)))
        .with_github_test_mode();
    Some((s, rt, db))
}

fn send(
    s: &State,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    headers: &[(&str, &str)],
) -> Response {
    let mut h = BTreeMap::from([("host".to_string(), HOST.to_string())]);
    for (k, v) in headers {
        h.insert(k.to_string(), v.to_string());
    }
    handle(
        s,
        &Request {
            method: method.into(),
            path: path.into(),
            query: Vec::new(),
            headers: h,
            body: body.map(<[u8]>::to_vec).unwrap_or_default(),
            peer: Some([127, 0, 0, 1].into()),
        },
    )
}

/// A request of a browser session.
fn call(s: &State, method: &str, path: &str, body: Option<&Value>, cookie: &str) -> Response {
    let text = body.map(|b| b.to_string().into_bytes());
    send(
        s,
        method,
        path,
        text.as_deref(),
        &[
            ("cookie", cookie),
            ("origin", ORIGIN),
            ("content-type", "application/json"),
        ],
    )
}

fn expect(r: Response, status: u16) -> Value {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    if r.body.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&r.body).unwrap()
}

fn session(r: &Response) -> String {
    assert!(r.status < 300, "{}", String::from_utf8_lossy(&r.body));
    r.header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

fn setup(s: &State) -> String {
    let r = call(
        s,
        "POST",
        "/v1/auth/setup",
        Some(&json!({"name": "admin", "password": PASSWORD})),
        "",
    );
    session(&r)
}

/// The session of a new user with the scopes `scopes`.
fn user(s: &State, admin: &str, name: &str, scopes: &[&str]) -> String {
    let tier = format!("{name}-tier");
    let body = json!({"scopes": scopes, "default_own_tokens": true});
    expect(
        call(
            s,
            "PUT",
            &format!("/v1/admin/tiers/{tier}"),
            Some(&body),
            admin,
        ),
        200,
    );
    let body = json!({"tier": tier, "password": PASSWORD, "manage_own_api_keys": true});
    expect(
        call(
            s,
            "PUT",
            &format!("/v1/admin/users/{name}"),
            Some(&body),
            admin,
        ),
        200,
    );
    let login = json!({"name": name, "password": PASSWORD});
    session(&call(s, "POST", "/v1/auth/login", Some(&login), ""))
}

fn sign(body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, HOOK.as_bytes());
    let hex: String = hmac::sign(&key, body)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256={hex}")
}

fn hook(s: &State, event: &str, body: &Value, signature: Option<&str>) -> Response {
    let text = body.to_string().into_bytes();
    let good = sign(&text);
    let mut h = vec![
        ("x-github-event", event),
        ("content-type", "application/json"),
    ];
    let sig = signature.unwrap_or(&good);
    h.push(("x-hub-signature-256", sig));
    send(s, "POST", "/v1/webhooks/github/infra", Some(&text), &h)
}

fn scenario(s: &State, name: &str, c: &str) -> Value {
    expect(
        call(s, "GET", &format!("/v1/scenarios/{name}"), None, c),
        200,
    )
}

fn sync(s: &State, c: &str) -> Value {
    expect(
        call(s, "POST", "/v1/github-sources/infra/sync", None, c),
        200,
    )
}

#[test]
fn a_source_syncs_its_branch_and_its_pull_requests() {
    let data = data("sync");
    let Some((s, rt)) = with_db("api_github_sync", &data, true) else {
        return;
    };
    let repo = Arc::new(Mutex::new(repo()));
    let api = rt.block_on(start_mock(Arc::clone(&repo)));
    let admin = setup(&s);

    // The secrets are sealed, and no answer gives them back.
    let put = json!({
        "repo": REPO, "api_base": api, "poll_seconds": 0,
        "token": TOKEN, "webhook_secret": HOOK
    });
    let r = call(&s, "PUT", "/v1/github-sources/infra", Some(&put), &admin);
    let text = String::from_utf8_lossy(&r.body).to_string();
    assert!(!text.contains(TOKEN) && !text.contains(HOOK), "{text}");
    let v = expect(r, 201);
    assert_eq!(
        (v["has_token"].clone(), v["has_webhook_secret"].clone()),
        (json!(true), json!(true))
    );
    let r = call(&s, "GET", "/v1/github-sources", None, &admin);
    let text = String::from_utf8_lossy(&r.body).to_string();
    assert!(!text.contains(TOKEN) && !text.contains(HOOK), "{text}");
    let v = expect(r, 200);
    assert_eq!(v["sources"][0]["api_base"], api.as_str());
    // An empty secret keeps the stored secret.
    let mut again = put.clone();
    again["token"] = json!("");
    again["webhook_secret"] = json!("");
    let v = expect(
        call(&s, "PUT", "/v1/github-sources/infra", Some(&again), &admin),
        200,
    );
    assert_eq!(v["has_token"], true);

    // A reader gets the source with no API base and no secret flag. A
    // reader cannot write or sync it.
    let reader = user(&s, &admin, "reader", &["rsim.whatif.read"]);
    let v = expect(call(&s, "GET", "/v1/github-sources", None, &reader), 200);
    let src = &v["sources"][0];
    assert_eq!(src["repo"], REPO);
    assert!(src.get("api_base").is_none() && src.get("has_token").is_none());
    assert_eq!(
        call(&s, "POST", "/v1/github-sources/infra/sync", None, &reader).status,
        403
    );
    assert_eq!(
        call(&s, "PUT", "/v1/github-sources/infra", Some(&put), &reader).status,
        403
    );

    // The branch: the scenarios and the suites, with the error of each file.
    let v = sync(&s, &admin);
    assert_eq!(v["last_sha"], "1111111111111111111111111111111111111111");
    let wan1 = scenario(&s, "wan1", &admin);
    assert_eq!(wan1["origin"], "github_branch");
    assert_eq!(wan1["source_slug"], "infra");
    assert_eq!(
        wan1["source_sha"],
        "1111111111111111111111111111111111111111"
    );
    assert_eq!(wan1["description"], "from git");
    let link = |scenario: &Value, port: u8| {
        assert_eq!(scenario["layers"].as_array().unwrap().len(), 1);
        assert_eq!(scenario["layers"][0]["title"], "link");
        assert_eq!(
            scenario["layers"][0]["edits"],
            json!([format!("link-down r1:Ethernet1/{port}")])
        );
    };
    link(&wan1, 1);
    assert_eq!(wan1["revisions"][0]["action"], "sync 1111111");
    assert_eq!(wan1["revisions"][0]["author"], "github:ann");
    assert!(wan1.get("sync_error").is_none(), "{wan1:#}");
    let bad = scenario(&s, "bad", &admin);
    assert!(
        bad["sync_error"].as_str().unwrap().starts_with("layer 1"),
        "{bad:#}"
    );
    assert_eq!(bad["layers"], json!([]));
    let suites = expect(call(&s, "GET", "/v1/suites", None, &admin), 200);
    assert_eq!(suites["suites"], json!([{"suite":"edge","assertions":0}]));
    let r = call(
        &s,
        "PATCH",
        "/v1/scenarios/wan1",
        Some(&json!({"description": "x"})),
        &admin,
    );
    assert_eq!(expect(r, 409)["code"], "read_only_scenario");

    // The same commit: 304 and no new revision.
    sync(&s, &admin);
    {
        let log = &repo.lock().unwrap().log;
        let last = log.iter().rev().find(|l| l.0 == "commits/main").unwrap();
        assert_eq!(last.3, 304);
    }
    assert_eq!(
        scenario(&s, "wan1", &admin)["revisions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // A pull request: open, push and close.
    let head1 = "7777777777777777777777777777777777777777";
    repo.lock().unwrap().pulls.push(MockPull {
        number: 7,
        head_ref: "change-wan1".into(),
        head_sha: head1.into(),
        author: "bob".into(),
        files: vec![(
            "scenarios/wan1.json".into(),
            "modified".into(),
            spec("wan1", "link-down r1:Ethernet1/2"),
        )],
    });
    sync(&s, &admin);
    let pr = scenario(&s, "wan1--pr-7", &admin);
    assert_eq!(pr["origin"], "github_pr");
    assert_eq!(pr["pr_number"], 7);
    assert_eq!(pr["source_ref"], "change-wan1");
    assert_eq!(pr["source_sha"], head1);
    link(&pr, 2);
    assert_eq!(pr["revisions"][0]["author"], "github:bob");
    let head2 = "8888888888888888888888888888888888888888";
    {
        let mut r = repo.lock().unwrap();
        r.pulls[0].head_sha = head2.into();
        r.pulls[0].files[0].2 = spec("wan1", "link-down r1:Ethernet1/3");
    }
    sync(&s, &admin);
    let pr = scenario(&s, "wan1--pr-7", &admin);
    assert_eq!(pr["source_sha"], head2);
    link(&pr, 3);
    assert_eq!(pr["revisions"].as_array().unwrap().len(), 2);
    assert_eq!(pr["revisions"][1]["action"], "sync 8888888");
    repo.lock().unwrap().pulls.clear();
    sync(&s, &admin);
    assert_eq!(
        call(&s, "GET", "/v1/scenarios/wan1--pr-7", None, &admin).status,
        404
    );

    // A new commit changes wan1 and removes bad.
    {
        let mut r = repo.lock().unwrap();
        r.commit("2222222222222222222222222222222222222222");
        r.files.insert(
            "scenarios/wan1.json".into(),
            spec("wan1", "link-down r1:Ethernet1/2"),
        );
        r.files.remove("scenarios/bad.json");
    }

    // The webhook: the signature of the raw body with the webhook secret.
    let push = json!({"ref": "refs/heads/main"});
    assert_eq!(hook(&s, "push", &push, Some("sha256=00")).status, 401);
    let mut unsigned = hook(&s, "push", &push, Some(""));
    assert_eq!(unsigned.status, 401);
    unsigned = send(&s, "POST", "/v1/webhooks/github/infra", Some(b"{}"), &[]);
    assert_eq!(unsigned.status, 401);
    assert!(s.github().pending().is_empty());
    assert_eq!(
        expect(hook(&s, "ping", &json!({}), None), 200)["queued"],
        false
    );
    let other = json!({"ref": "refs/heads/other"});
    assert_eq!(expect(hook(&s, "push", &other, None), 200)["queued"], false);
    assert_eq!(expect(hook(&s, "push", &push, None), 202)["queued"], true);
    let pr_event = json!({"action": "closed", "pull_request": {"base": {"ref": "main"}}});
    assert_eq!(
        expect(hook(&s, "pull_request", &pr_event, None), 202)["queued"],
        true
    );
    // A delivery of the content type application/x-www-form-urlencoded has
    // the JSON in the field payload.
    let form = format!("payload={}", "%7B%22ref%22%3A%22refs%2Fheads%2Fmain%22%7D");
    let sig = sign(form.as_bytes());
    let r = send(
        &s,
        "POST",
        "/v1/webhooks/github/infra",
        Some(form.as_bytes()),
        &[
            ("x-github-event", "push"),
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-hub-signature-256", &sig),
        ],
    );
    assert_eq!(expect(r, 202)["queued"], true);
    let r = send(
        &s,
        "POST",
        "/v1/webhooks/github/infra",
        Some(b"not json"),
        &[
            ("x-github-event", "push"),
            ("x-hub-signature-256", &sign(b"not json")),
        ],
    );
    assert_eq!(expect(r, 422)["code"], "invalid_body");
    assert_eq!(s.github().pending(), ["infra"]);
    let done = rsim_api::github::run_due(&s);
    assert_eq!(done, [("infra".to_string(), Ok(()))]);
    assert!(s.github().pending().is_empty());
    let wan1 = scenario(&s, "wan1", &admin);
    assert_eq!(wan1["revisions"].as_array().unwrap().len(), 2);
    assert_eq!(wan1["revisions"][1]["action"], "sync 2222222");
    link(&wan1, 2);
    assert_eq!(
        call(&s, "GET", "/v1/scenarios/bad", None, &admin).status,
        404
    );

    // A newer snapshot: a read of the scenario moves it onto the snapshot.
    let first = snapshot_name(fixture_store::TIME);
    assert_eq!(wan1["base"], first.as_str());
    let time = fixture_store::write_triangle_config(&data, "r2", "interface loopback8\n");
    let second = snapshot_name(time);
    assert_eq!(call(&s, "GET", "/v1/twins/store", None, &admin).status, 307);
    s.wait_store();
    let wan1 = scenario(&s, "wan1", &admin);
    assert_eq!(wan1["base"], second.as_str());
    link(&wan1, 2);
    assert_eq!(
        wan1["revisions"][2]["action"],
        format!("rebase to {second}")
    );

    // A section replacement whose base hash a newer snapshot changes: the
    // rebase is a layer conflict and the sync error of the scenario.
    let mut config = fixture_store::triangle_config("r1");
    config.push_str("interface loopback9\n  description candidate\n");
    let cfg = json!({
        "rsim_scenario_spec": 1, "name": "cfg",
        "layers": [{"edits": [{
            "kind": "replace-section", "device": "r1", "section": "config",
            "base_hash": fixture_store::config_hash(&data, "r1"), "text": config
        }]}]
    });
    {
        let mut r = repo.lock().unwrap();
        r.commit("3333333333333333333333333333333333333333");
        r.files.insert("scenarios/cfg.json".into(), cfg.to_string());
    }
    sync(&s, &admin);
    assert!(scenario(&s, "cfg", &admin).get("sync_error").is_none());
    let time = fixture_store::write_triangle_config(&data, "r1", "interface loopback8\n");
    assert_eq!(call(&s, "GET", "/v1/twins/store", None, &admin).status, 307);
    s.wait_store();
    let third = snapshot_name(time);
    let r = call(&s, "GET", "/v1/scenarios/cfg", None, &admin);
    assert_eq!(expect(r, 409)["code"], "layer_conflict");
    let list = expect(call(&s, "GET", "/v1/scenarios", None, &admin), 200);
    let cfg = list["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["scenario"] == "cfg")
        .unwrap()
        .clone();
    assert!(
        cfg["sync_error"].as_str().unwrap().starts_with("layer 1"),
        "{cfg:#}"
    );
    assert_ne!(cfg["base"], third.as_str());

    // The removal of the source removes its scenarios and suites.
    assert_eq!(
        call(&s, "DELETE", "/v1/github-sources/infra", None, &admin).status,
        204
    );
    assert_eq!(
        call(&s, "GET", "/v1/scenarios/wan1", None, &admin).status,
        404
    );
    let suites = expect(call(&s, "GET", "/v1/suites", None, &admin), 200);
    assert_eq!(suites["suites"], json!([]));
}

#[test]
fn a_secret_needs_the_secret_key_and_an_api_base_is_checked() {
    let data = data("key");
    let Some((s, _rt)) = with_db("api_github_key", &data, false) else {
        return;
    };
    let admin = setup(&s);
    let put = json!({"repo": REPO, "token": TOKEN});
    let r = call(&s, "PUT", "/v1/github-sources/infra", Some(&put), &admin);
    assert_eq!(expect(r, 409)["code"], "no_secret_key");
    let put = json!({"repo": REPO, "api_base": "https://169.254.169.254"});
    let r = call(&s, "PUT", "/v1/github-sources/infra", Some(&put), &admin);
    assert_eq!(expect(r, 422)["code"], "invalid_record");
    let put = json!({"repo": "not a repo"});
    let r = call(&s, "PUT", "/v1/github-sources/infra", Some(&put), &admin);
    assert_eq!(expect(r, 422)["code"], "invalid_record");
    let put = json!({"repo": REPO, "poll_seconds": 10});
    let r = call(&s, "PUT", "/v1/github-sources/infra", Some(&put), &admin);
    assert_eq!(expect(r, 422)["code"], "invalid_record");
    let v = expect(
        call(
            &s,
            "PUT",
            "/v1/github-sources/infra",
            Some(&json!({"repo": REPO})),
            &admin,
        ),
        201,
    );
    assert_eq!(v["api_base"], "https://api.github.com");
    assert_eq!(v["has_webhook_secret"], false);
    // With no webhook secret each webhook is refused.
    let r = send(
        &s,
        "POST",
        "/v1/webhooks/github/infra",
        Some(b"{}"),
        &[("x-github-event", "ping")],
    );
    assert_eq!(r.status, 401);
    let r = send(&s, "POST", "/v1/webhooks/github/nope", Some(b"{}"), &[]);
    assert_eq!(r.status, 404);
}

#[test]
fn a_server_with_no_inventory_has_no_git_source() {
    let data = data("none");
    let s = State::new(settings(&data));
    let r = send(&s, "GET", "/v1/github-sources", None, &[]);
    assert_eq!(expect(r, 404)["code"], "no_inventory");
    let r = send(&s, "POST", "/v1/webhooks/github/infra", Some(b"{}"), &[]);
    assert_eq!(expect(r, 404)["code"], "no_inventory");
    assert!(rsim_api::github::run_due(&s).is_empty());
}

#[test]
#[ignore = "slow-e2e"]
fn partial_listings_keep_the_completed_head_until_the_same_commit_can_be_retried() {
    let data = data("partial");
    let (s, rt, db) = with_database("api_github_partial", &data, true)
        .expect("the slow GitHub sync test requires RSIM_TEST_DATABASE_URL");
    let repo = Arc::new(Mutex::new(repo()));
    let api = rt.block_on(start_mock(repo.clone()));
    let admin = setup(&s);
    let put = json!({"repo": REPO, "api_base": api, "poll_seconds": 0});
    expect(
        call(&s, "PUT", "/v1/github-sources/infra", Some(&put), &admin),
        201,
    );
    let files = |count: usize| {
        (0..count)
            .map(|i| {
                let name = if i + 1 == count {
                    "zz".to_string()
                } else {
                    format!("f{i:03}")
                };
                let text = json!({"rsim_scenario_spec":1,"name":name,"layers":[]}).to_string();
                (format!("scenarios/{name}.json"), "added".to_string(), text)
            })
            .collect()
    };
    let first = "a".repeat(40);
    let second = "b".repeat(40);
    let third = "c".repeat(40);
    repo.lock().unwrap().pulls.push(MockPull {
        number: 7,
        head_sha: first.clone(),
        head_ref: "topic".into(),
        author: "bob".into(),
        files: files(199),
    });
    let sync_now = || sync(&s, &admin);
    let head = || scenario(&s, "zz--pr-7", &admin)["source_sha"].clone();
    let listed =
        |name: &str| call(&s, "GET", &format!("/v1/scenarios/{name}"), None, &admin).status;
    let check_pull = |count: usize, sha: &str| {
        let listing = expect(call(&s, "GET", "/v1/scenarios", None, &admin), 200);
        let mut actual = Vec::new();
        for row in listing["scenarios"].as_array().unwrap() {
            let name = row["scenario"].as_str().unwrap();
            if name.ends_with("--pr-7") || row["pr_number"] == 7 {
                assert_eq!(row["pr_number"], 7, "{name}");
                assert_eq!(row["source_slug"], "infra", "{name}");
                assert_eq!(row["source_sha"], sha, "{name}");
                actual.push(name);
            }
        }
        actual.sort_unstable();
        let mut expected: Vec<_> = (0..count.saturating_sub(1))
            .map(|i| format!("f{i:03}--pr-7"))
            .collect();
        if count > 0 {
            expected.push("zz--pr-7".to_owned());
        }
        assert_eq!(actual, expected);
    };
    let suite_present = || {
        expect(call(&s, "GET", "/v1/suites", None, &admin), 200)
            .to_string()
            .contains("\"edge\"")
    };
    let original = sync_now()["last_sha"].clone();
    assert_eq!(head(), first);
    check_pull(199, &first);
    assert_eq!(listed("f197--pr-7"), 200);
    {
        let mut r = repo.lock().unwrap();
        r.pulls[0].head_sha = second.clone();
        r.pulls[0].files = files(200);
    }
    sync_now();
    assert_eq!(head(), second);
    check_pull(200, &second);
    assert_eq!(listed("f198--pr-7"), 200);
    {
        let mut r = repo.lock().unwrap();
        r.pulls[0].head_sha = third.clone();
        r.pulls[0].files = files(201);
    }
    for _ in 0..2 {
        assert!(sync_now()["last_error"].as_str().unwrap().contains("200"));
        assert_eq!(head(), second);
        check_pull(200, &second);
        assert_eq!(listed("f199--pr-7"), 404);
    }
    repo.lock().unwrap().pulls[0].files = files(200);
    for (resource, status) in [
        ("pulls/7/files?per_page=100&page=2", 500),
        ("pulls/7/files?per_page=100&page=2", 404),
        ("pulls/7/files?per_page=100&page=1", 404),
        ("pulls?state=open&base=main&per_page=100", 404),
    ] {
        repo.lock()
            .unwrap()
            .failures
            .insert(resource.into(), status);
        assert!(
            sync_now()["last_error"]
                .as_str()
                .unwrap()
                .contains(&status.to_string())
        );
        assert_eq!(head(), second);
        check_pull(200, &second);
        assert!(suite_present());
        assert_eq!(listed("wan1"), 200);
        repo.lock().unwrap().failures.clear();
    }
    repo.lock().unwrap().log.clear();
    sync_now();
    assert_eq!(head(), third);
    check_pull(200, &third);
    assert!(
        repo.lock()
            .unwrap()
            .log
            .iter()
            .any(|entry| entry.0.ends_with("page=3"))
    );
    // Simulate an interrupted write without changing any upstream file or SHA.
    assert!(
        rt.block_on(db.delete_scenario("f198--pr-7", "fixture"))
            .unwrap()
    );
    check_pull(199, &third);
    assert_eq!(listed("f198--pr-7"), 404);
    sync_now();
    assert_eq!(listed("f198--pr-7"), 200);
    check_pull(200, &third);
    let new_branch = "d".repeat(40);
    {
        let mut r = repo.lock().unwrap();
        r.commit(&new_branch);
        for folder in ["scenarios", "suites"] {
            r.failures
                .insert(format!("contents/{folder}?ref={new_branch}"), 404);
        }
    }
    let partial = sync_now();
    assert_eq!(partial["last_sha"], original);
    assert!(partial["last_error"].as_str().unwrap().contains("404"));
    assert_eq!(listed("wan1"), 200);
    assert_eq!(head(), third);
    check_pull(200, &third);
    assert!(suite_present());
    repo.lock().unwrap().failures.clear();
    assert_eq!(sync_now()["last_sha"], new_branch);
    {
        let mut r = repo.lock().unwrap();
        r.commit(&"e".repeat(40));
        r.files.clear();
        r.pulls[0].files = vec![("scenarios/zz.json".into(), "removed".into(), String::new())];
    }
    sync_now();
    check_pull(0, "");
    assert_eq!(listed("zz--pr-7"), 404);
    assert_eq!(listed("wan1"), 404);
    assert!(!suite_present());
}
