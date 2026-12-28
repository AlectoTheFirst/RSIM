//! The redirect, the two views of a single execution and multi-device scopes.

use super::{Principal, Request, Response, Settings, State, handle, route};
use serde_json::{Value, json};

fn state() -> State {
    State::new(Settings {
        listen: ([127, 0, 0, 1], 8787).into(),
        store: None,
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
}

fn request(url: &str) -> Request {
    let (path, params) = url.split_once('?').unwrap_or((url, ""));
    Request {
        method: "GET".into(),
        path: path.into(),
        query: url::form_urlencoded::parse(params.as_bytes())
            .into_owned()
            .collect(),
        headers: [("host".into(), "127.0.0.1:8787".into())].into(),
        ..Default::default()
    }
}

fn get(s: &State, url: &str) -> Response {
    let r = handle(s, &request(url));
    assert_eq!(r.status, 200, "{url}: {}", String::from_utf8_lossy(&r.body));
    r
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

#[test]
fn redirect_selects_the_full_answer_and_drawing_without_changing_the_query_id() {
    let s = state();
    let root = "/v1/twins/builtin.leaf-spine/queries";
    for body in [
        json!({"source.ip":"10.1.0.10","destination.ip":"10.2.0.10","network.transport":"tcp","source.port":40000,"destination.port":22}),
        json!({"mode":"set","source.ip":"10.1.0.10","destination.ip":"10.2.0.10,10.3.0.10","network.transport":"tcp","destination.port":22}),
    ] {
        let post = |params: &str| {
            let mut r = request(&format!("{root}{params}"));
            r.method = "POST".into();
            r.body = body.to_string().into_bytes();
            let response = handle(&s, &r);
            assert_eq!(response.status, 303);
            response.header("location").unwrap().to_string()
        };
        let plain = post("");
        let url = post("?form=full&drawing=true");
        assert_eq!(url, format!("{plain}?form=full&drawing=true"));
        assert_eq!(post("?form=full"), format!("{plain}?form=full"));
        assert_eq!(json(&get(&s, &plain))["form"], "summary");
        let combined = get(&s, &url);
        let mut both = json(&combined);
        let drawing = both.as_object_mut().unwrap().remove("drawing").unwrap();
        assert_eq!(drawing, json(&get(&s, &format!("{plain}/topology"))));
        let full = get(&s, &format!("{plain}?form=full"));
        assert_eq!(both, json(&full));
        assert_ne!(combined.header("etag"), full.header("etag"));
        let mut again = request(&url);
        again.headers.insert(
            "if-none-match".into(),
            combined.header("etag").unwrap().into(),
        );
        assert_eq!(handle(&s, &again).status, 304);
    }
}

#[test]
fn a_query_only_reader_cannot_revalidate_a_drawing() {
    let s = state();
    let user = Principal {
        user_id: 1,
        name: "reader".into(),
        auth_source: rsim_inventory::AuthSource::Local,
        tiers: Vec::new(),
        scopes: vec![rsim_inventory::SCOPE_TWIN_QUERY.into()],
        allowed_tables: None,
        via: rsim_inventory::Via::Session,
    };
    let mut r = request("/v1/twins/builtin.leaf-spine/queries/q?form=full&drawing=true");
    r.headers.insert(
        "if-none-match".into(),
        format!(
            "\"builtin.leaf-spine.{}.drawing\"",
            super::contract_version()
        ),
    );
    let parts: Vec<_> = r.path.trim_start_matches('/').split('/').collect();
    assert_eq!(route(&s, &r, &parts, Some(&user)).unwrap_err().status, 403);
    let bad = request("/v1/twins/builtin.leaf-spine/queries/q?form=steps&drawing=true");
    assert_eq!(handle(&s, &bad).status, 422);
}

#[test]
fn redirect_keeps_the_order_and_encoding_of_down_links() {
    let r = request("/queries?down=b%3Ae%2F1&form=full&down=a%3Ae%2F2&drawing=true");
    assert_eq!(
        super::answer_query(&r),
        "?form=full&drawing=true&down=b%3Ae%2F1&down=a%3Ae%2F2"
    );
}

#[test]
fn one_neighbourhood_matches_the_induced_graph_including_cross_links() {
    let s = state();
    let root = "/v1/twins/builtin.leaf-spine/topology?layer=physical,overlay,underlay&claims=link-speed-duplex";
    let read = |params: &str| get(&s, &format!("{root}&{params}")).body;
    let both = read("around=leaf1&around=leaf2&around=leaf1&hops=1");
    assert_eq!(both, read("device=leaf1,leaf2,spine1,spine2"));
    assert_eq!(
        read("around=leaf1&around=leaf2&hops=0"),
        read("device=leaf1,leaf2")
    );
    assert_eq!(
        read("around=leaf2&around=leaf1&device=leaf1,leaf3,spine1"),
        read("device=leaf1,spine1")
    );
    let bad = request(&format!("{root}&around=missing&around=leaf2"));
    assert_eq!(handle(&s, &bad).status, 422);
}
