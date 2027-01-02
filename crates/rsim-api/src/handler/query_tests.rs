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

fn leaf_query(s: &State) -> String {
    let mut post = request("/v1/twins/builtin.leaf-spine/queries");
    post.method = "POST".into();
    post.body = json!({
        "source.ip":"10.1.0.10","destination.ip":"10.2.0.10",
        "network.transport":"tcp","source.port":40000,"destination.port":22,"reply":true
    })
    .to_string()
    .into_bytes();
    let response = handle(s, &post);
    assert_eq!(response.status, 303);
    let location = response.header("location").unwrap();
    assert!(location.starts_with("/v1/twins/builtin.leaf-spine/queries/q"));
    location.to_owned()
}

#[test]
fn query_diff_serializes_changed_reply_causes_and_ingress() {
    use rsim_contract::json::{AnswerJson, PathAnswerOut};

    let s = state();
    let answer = get(&s, &format!("{}?form=full", leaf_query(&s)));
    let path: PathAnswerOut = serde_json::from_slice(&answer.body).unwrap();
    let compare = |before: &AnswerJson, after: &AnswerJson| {
        let result =
            rsim_cli::diff::query("leaf-spine", "q", &path.twin, &path.twin, before, after);
        let response = super::json_response(&result);
        assert_eq!(response.status, 200);
        json(&response)["diff"].clone()
    };
    let mut before = path.answer;
    let mut after = before.clone();
    after.replies[0].answer.as_mut().unwrap().ingress.clear();
    let diff = compare(&before, &after);
    assert_eq!(
        diff["branches"][0]["reply"]["diff"]["ingress_changed"],
        true
    );
    assert!(diff.get("ingress_changed").is_none());
    for (a, why) in [
        (&mut before, "no reply ingress"),
        (&mut after, "reply over the node budget 1"),
    ] {
        let r = &mut a.replies[0];
        r.ran = false;
        r.answer = None;
        r.not_run_reason = Some(why.into());
    }
    assert_eq!(compare(&before, &before)["branches"], json!([]));
    let diff = compare(&before, &after);
    let reply = &diff["branches"][0]["reply"];
    assert_eq!(reply["before_not_run_reason"], "no reply ingress");
    assert_eq!(reply["not_run_reason"], "reply over the node budget 1");
    assert_eq!(reply["before_ran"], false);
    assert_eq!(reply["ran"], false);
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
        let against = "builtin.leaf-spine";
        let views = post(&format!("?form=full&drawing=true&against={against}"));
        let mut all = json(&get(&s, &views));
        assert_eq!(
            all.as_object_mut().unwrap().remove("comparison").unwrap(),
            json(&get(&s, &format!("{plain}/diff?against={against}")))
        );
        assert_eq!(all, json(&combined));
        let compact = get(&s, &post("?form=full&compact=true"));
        assert_ne!(compact.header("etag"), full.header("etag"));
        let compact = json(&compact);
        assert_eq!(compact["kind"], "compact_trace");
        let mut full_result = compact["result"].clone();
        let mut ids = compact["trace"]["branches"].as_array().unwrap().iter();
        expand_trace(&mut full_result["answer"], &compact["trace"], &mut ids);
        assert!(ids.next().is_none());
        assert_eq!(full_result, json(&full));
        let mut mapped = json(&get(&s, &post("?form=full&compact=true&drawing=true")));
        assert_eq!(
            mapped.as_object_mut().unwrap().remove("drawing").unwrap(),
            drawing
        );
        assert_eq!(mapped, compact);
        let mut compared = json(&get(
            &s,
            &post(&format!("?form=full&compact=true&against={against}")),
        ));
        assert_eq!(
            compared
                .as_object_mut()
                .unwrap()
                .remove("comparison")
                .unwrap(),
            json(&get(&s, &format!("{plain}/diff?against={against}")))
        );
        assert_eq!(compared, compact);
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
    let mut user = Principal {
        user_id: 1,
        name: "reader".into(),
        auth_source: rsim_inventory::AuthSource::Local,
        tiers: Vec::new(),
        scopes: vec![rsim_inventory::SCOPE_TWIN_QUERY.into()],
        allowed_tables: None,
        via: rsim_inventory::Via::Session,
    };
    let mut r = request(&format!("{}?form=full&drawing=true", leaf_query(&s)));
    let parts: Vec<_> = r.path.trim_start_matches('/').split('/').collect();
    user.scopes.push(rsim_inventory::SCOPE_TWIN_TOPOLOGY.into());
    let drawing = route(&s, &r, &parts, Some(&user)).unwrap();
    assert_eq!(drawing.status, 200);
    assert!(json(&drawing)["drawing"].is_object());
    r.headers.insert(
        "if-none-match".into(),
        drawing.header("etag").unwrap().into(),
    );
    assert_eq!(route(&s, &r, &parts, Some(&user)).unwrap().status, 304);
    user.scopes.pop();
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
    let check = |params: &str, nodes: &[&str], links: &[(&str, &str, &str)]| {
        let body = read(params);
        assert_eq!(
            body,
            read(&format!("device={}", nodes.join(","))),
            "{params}"
        );
        let graph: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(graph["layers"], json!(["physical", "overlay", "underlay"]));
        let ids: Vec<_> = graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| {
                assert_eq!(n["kind"], "device");
                assert_eq!(n["device"], n["id"]);
                n["id"].as_str().unwrap()
            })
            .collect();
        assert_eq!(ids, nodes, "{params}");
        let edges = graph["edges"].as_array().unwrap();
        assert_eq!(edges.len(), links.len(), "{params}: {edges:?}");
        for (edge, &(layer, from, to)) in edges.iter().zip(links) {
            let (separator, claims) = match layer {
                "physical" => ("|", json!({"link-speed-duplex":"unknown"})),
                "overlay" => (">", json!({})),
                _ => panic!("unexpected layer {layer}"),
            };
            assert_eq!(
                edge["id"],
                format!("{layer}:{from}{separator}{to}"),
                "{params}"
            );
            assert_eq!(edge["layer"], layer);
            assert_eq!(edge["from"], from);
            assert_eq!(edge["to"], to);
            assert_eq!(edge["claims"], claims, "{edge}");
        }
    };
    let links = [
        ("overlay", "leaf1", "leaf2"),
        ("overlay", "leaf2", "leaf1"),
        ("physical", "leaf1", "spine1"),
        ("physical", "leaf1", "spine2"),
        ("physical", "leaf2", "spine1"),
        ("physical", "leaf2", "spine2"),
    ];
    check(
        "around=leaf1&around=leaf2&around=leaf1&hops=1",
        &["leaf1", "leaf2", "spine1", "spine2"],
        &links,
    );
    check(
        "around=leaf1&around=leaf2&hops=0",
        &["leaf1", "leaf2"],
        &links[..2],
    );
    check(
        "around=leaf2&around=leaf1&device=leaf1,leaf3,spine1",
        &["leaf1", "spine1"],
        &links[2..3],
    );
    let bad = request(&format!("{root}&around=missing&around=leaf2"));
    let error = handle(&s, &bad);
    assert_eq!(error.status, 422);
    assert_eq!(json(&error)["code"], "invalid_filter");
    assert_eq!(json(&error)["detail"], "missing is not a device");
}

fn expand_trace(answer: &mut Value, trace: &Value, rows: &mut std::slice::Iter<'_, Value>) {
    for branch in answer["branches"].as_array_mut().unwrap() {
        assert_eq!(branch["steps"], json!([]));
        for id in rows.next().unwrap().as_array().unwrap() {
            let mut step = trace["steps"][id.as_u64().unwrap() as usize].clone();
            for field in ["input", "output"] {
                step[field] = trace["packets"][step[field].as_u64().unwrap() as usize].clone();
            }
            for source in step["provenance"].as_array_mut().unwrap() {
                *source = trace["sources"][source.as_u64().unwrap() as usize].clone();
            }
            branch["steps"].as_array_mut().unwrap().push(step);
        }
    }
    for reply in answer["replies"].as_array_mut().unwrap() {
        if !reply["answer"].is_null() {
            expand_trace(&mut reply["answer"], trace, rows);
        }
    }
}

#[test]
fn hidden_exact_matches_cannot_change_visible_search_results_or_validate_a_cache() {
    let s = state();
    let user = Principal {
        user_id: 1,
        name: "tables".into(),
        auth_source: rsim_inventory::AuthSource::Local,
        tiers: vec![],
        scopes: vec!["rsim.twin.tables".into()],
        allowed_tables: Some(vec!["functions".into()]),
        via: rsim_inventory::Via::Session,
    };
    let mut r = request("/v1/twins/builtin.leaf-spine/search?q=eth9");
    let full = get(&s, "/v1/twins/builtin.leaf-spine/search?q=eth9");
    let unrestricted = json(&full);
    let tables: Vec<_> = unrestricted["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["table"].as_str().unwrap())
        .collect();
    assert_eq!(tables, ["attachments", "edge-interfaces"]);
    r.headers
        .insert("if-none-match".into(), full.header("etag").unwrap().into());
    let parts: Vec<_> = r.path.trim_start_matches('/').split('/').collect();
    let response = route(&s, &r, &parts, Some(&user)).unwrap();
    assert_eq!(response.status, 200);
    assert!(response.header("etag").is_none());
    let groups = json(&response)["groups"].clone();
    assert_eq!(groups.as_array().unwrap().len(), 1);
    assert_eq!(groups[0]["table"], "functions");
    assert_eq!(
        groups[0]["filters"],
        json!([{"column":"function","op":"contains","value":"eth9","rows":8}])
    );
    assert_eq!(groups[0]["total"], 8);
    assert_eq!(
        groups[0]["columns"],
        json!(["function", "device", "kind", "provenance"])
    );
    let rows: Vec<_> = ["leaf1", "leaf2", "leaf3", "leaf4"]
        .into_iter()
        .flat_map(|leaf| {
            [
                json!([
                    format!("{leaf}/in/eth9"),
                    leaf,
                    "ingress",
                    [format!("{leaf}.conf:1-1")]
                ]),
                json!([
                    format!("{leaf}/out/eth9"),
                    leaf,
                    "egress",
                    [format!("{leaf}.conf:50-50")]
                ]),
            ]
        })
        .collect();
    assert_eq!(groups[0]["rows"], json!(rows));
}

#[test]
fn table_and_masked_step_permissions_apply_before_revalidation() {
    let s = state();
    let mut user = Principal {
        user_id: 1,
        name: "reader".into(),
        auth_source: rsim_inventory::AuthSource::Local,
        tiers: vec![],
        scopes: vec!["rsim.twin.query".into(), "rsim.twin.tables".into()],
        allowed_tables: Some(vec!["functions".into()]),
        via: rsim_inventory::Via::Session,
    };
    let url = "/v1/twins/builtin.leaf-spine/tables/devices/diff?against=builtin.ecmp";
    let response = get(&s, url);
    let mut r = request(url);
    r.headers.insert(
        "if-none-match".into(),
        response.header("etag").unwrap().into(),
    );
    let parts: Vec<_> = r.path.trim_start_matches('/').split('/').collect();
    assert_eq!(route(&s, &r, &parts, Some(&user)).unwrap_err().status, 403);
    user.allowed_tables = Some(vec!["devices".into()]);
    assert_eq!(route(&s, &r, &parts, Some(&user)).unwrap().status, 304);
    let location = leaf_query(&s);
    let full = json(&get(&s, &format!("{location}?form=full")));
    assert!(full["answer"]["branches"][0]["steps"][0].is_object());
    let suffix = "/branches/0/steps/0?source_lines=true";
    let mut step = request(&format!("{location}{suffix}"));
    let parts: Vec<_> = step.path.trim_start_matches('/').split('/').collect();
    user.scopes.push(rsim_inventory::SCOPE_TWIN_SOURCES.into());
    let first = route(&s, &step, &parts, Some(&user)).unwrap();
    assert_eq!(first.status, 200);
    let tag = first.header("etag").unwrap();
    step.headers.insert("if-none-match".into(), tag.into());
    user.scopes.pop();
    assert_eq!(
        route(&s, &step, &parts, Some(&user)).unwrap_err().status,
        403
    );
    user.scopes.push(rsim_inventory::SCOPE_TWIN_SOURCES.into());
    let hit = route(&s, &step, &parts, Some(&user)).unwrap();
    assert_eq!(hit.status, 304);
    assert_eq!(hit.header("etag"), Some(tag));
    assert!(hit.body.is_empty());
    step.headers
        .insert("if-none-match".into(), "\"older\"".into());
    let miss = route(&s, &step, &parts, Some(&user)).unwrap();
    assert_eq!(miss.status, 200);
    assert_eq!(miss.body, first.body);

    for id in ["q", "h00000000000000000000000000000000"] {
        for (resource, validator) in [
            (suffix, tag),
            ("", get(&s, &location).header("etag").unwrap()),
        ] {
            let mut absent = request(&format!(
                "/v1/twins/builtin.leaf-spine/queries/{id}{resource}"
            ));
            let parts: Vec<_> = absent.path.trim_start_matches('/').split('/').collect();
            for conditional in [false, true] {
                if conditional {
                    absent
                        .headers
                        .insert("if-none-match".into(), validator.into());
                }
                let problem = route(&s, &absent, &parts, Some(&user)).unwrap_err();
                assert_eq!(
                    problem.status, 404,
                    "{id}{resource} conditional={conditional}"
                );
                assert_eq!(problem.code, "no_such_query");
            }
        }
    }
}
