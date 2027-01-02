use super::*;
use rsim_tui::app::{Done, run as request};
use rsim_tui::client::ApiError;

fn only(mut jobs: Vec<Job>) -> Job {
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    jobs.remove(0)
}

fn value(response: &mut Done) -> &mut Value {
    let Done::Json { result: Ok(v), .. } = response else {
        panic!("{response:?}");
    };
    v
}

fn progressive(a: &mut App, api: &Api) -> Job {
    let post = only(a.command(PATH));
    assert!(matches!(post, Job::Post { .. }));
    let steps = only(a.done(request(api, post)));
    assert!(
        matches!(&steps, Job::Json { query, .. } if query == &[("form".into(), "steps".into())])
    );
    let full = only(a.done(request(api, steps)));
    assert!(!a.query.as_ref().unwrap().answer.as_ref().unwrap().full);
    assert!(matches!(&full, Job::Json { query, .. } if query == &[
        ("form".into(), "full".into()), ("drawing".into(), "true".into())
    ]));
    full
}

fn add_peer(drawing: &mut Value) {
    drawing["nodes"].as_array_mut().unwrap().push(json!({
        "kind":"peer","id":"peer:external","device":null,"label":"external"
    }));
    drawing["edges"].as_array_mut().unwrap().push(json!({
        "id":"peer-edge","from":"leaf1","to":"peer:external","layer":"overlay",
        "facts":{},"provenance":[],"claims":{},"branches":[0]
    }));
    drawing["kind"] = json!("path_drawing_partial");
}

#[test]
fn fallback_keeps_the_same_endpoints_and_warning_in_both_arrival_orders() {
    let mut layouts = Vec::new();
    for drawing_first in [true, false] {
        let (mut a, api) = started_trace(false);
        let Job::Json { id, path, .. } = progressive(&mut a, &api) else {
            unreachable!()
        };
        let hosts = only(a.command("topology"));
        assert!(a.done(request(&api, hosts)).is_empty());
        let mut jobs = a.done(Done::Json {
            id,
            result: Err(ApiError::TooLarge { path }),
        });
        assert_eq!(jobs.len(), 2);
        let mut drawing = request(&api, jobs.pop().unwrap());
        let mut full = request(&api, jobs.pop().unwrap());
        add_peer(value(&mut drawing));
        value(&mut full)["answer"]["branches_cut"] = json!({"listed":2,"total":47});
        let (first, last) = if drawing_first {
            (drawing, full)
        } else {
            (full, drawing)
        };
        assert!(a.done(first).is_empty());
        assert!(a.topology.as_ref().unwrap().paths.is_none());
        let around = only(a.done(last));
        let Job::Json { query, .. } = &around else {
            unreachable!()
        };
        let centres: Vec<_> = query
            .iter()
            .filter(|(k, _)| k == "around")
            .map(|(_, d)| d.as_str())
            .collect();
        assert_eq!(centres, ["leaf1", "leaf2", "spine1", "spine2"]);
        assert!(a.done(request(&api, around)).is_empty());
        assert_eq!(a.error, None);
        let view = a.topology.as_ref().unwrap();
        assert_eq!(view.issues, ["Paths 2 of 47 listed"]);
        let links = links_of(&a);
        for (x, y) in [
            ("leaf1", "peer:external"),
            ("leaf1", "source:10.1.0.10"),
            ("end:host2", "leaf2"),
        ] {
            assert!(links.contains(&link(x, y, LinkKind::Path)), "{links:?}");
        }
        layouts.push(view.layout.clone());
    }
    assert_eq!(layouts[0], layouts[1]);
}

#[test]
fn a_refused_expansion_uses_only_physical_device_names() {
    let (mut a, api) = started_trace(false);
    let mut response = request(&api, progressive(&mut a, &api));
    add_peer(&mut value(&mut response)["drawing"]);
    assert!(a.done(response).is_empty());
    let mut jobs = a.command("topology");
    assert_eq!(jobs.len(), 2);
    assert!(a.done(request(&api, jobs.pop().unwrap())).is_empty());
    let Job::Json { id, .. } = only(jobs) else {
        unreachable!()
    };
    let retry = only(a.done(Done::Json {
        id,
        result: Err(ApiError::Problem {
            status: 422,
            node_count: None,
            code: "invalid_filter".into(),
            title: "Too many nodes".into(),
            detail: "the view has 2300 nodes".into(),
        }),
    }));
    assert!(
        matches!(&retry, Job::Json { query, .. } if query[0] == ("device".into(), "leaf1,leaf2,spine1,spine2".into()))
    );
    assert!(a.done(request(&api, retry)).is_empty());
    assert_eq!(a.error, None);
    assert!(links_of(&a).contains(&link("leaf1", "peer:external", LinkKind::Path)));
    let issues = &a.topology.as_ref().unwrap().issues;
    assert!(issues.iter().any(|i| i == "Only some paths are drawn"));
    assert!(issues.iter().any(|i| i.contains("Neighbours unavailable")));
}

#[test]
fn inline_drawing_uses_two_executions_and_one_neighbourhood_at_each_size() {
    for count in [1, 50, 300] {
        let (mut a, api) = started_trace(false);
        // The POST registers the request. The two query GETs execute it.
        let mut full = request(&api, progressive(&mut a, &api));
        let out = &mut value(&mut full)["drawing"];
        assert_eq!(out["kind"], "path_drawing");
        let ids: Vec<_> = (0..count).map(|i| format!("switch-{i:03}")).collect();
        out["nodes"] = Value::Array(
            ids.iter()
                .map(|d| {
                    json!({
                        "kind":"device","id":d,"device":d,"label":d
                    })
                })
                .collect(),
        );
        out["edges"] = json!(
            ids.windows(2)
                .map(|p| json!({
                    "id":format!("edge-{}",p[0]),"from":p[0],"to":p[1],"layer":"physical",
                    "facts":{},"provenance":[],"claims":{},"branches":[0]
                }))
                .collect::<Vec<_>>()
        );
        // Vary the size without introducing synthetic endpoint links.
        value(&mut full)["answer"]["branches"] = json!([]);
        let jobs = if count == 50 {
            let jobs = a.command("topology");
            assert!(a.done(request(&api, only(jobs))).is_empty());
            a.done(full)
        } else {
            assert!(a.done(full).is_empty());
            let mut jobs = a.command("topology");
            assert_eq!(jobs.len(), 2);
            let hosts = jobs.pop().unwrap();
            assert!(matches!(&hosts,Job::Json{path,..} if path.ends_with("/devices/rows")));
            assert!(a.done(request(&api, hosts)).is_empty());
            jobs
        };
        let Job::Json { id, path, query } = only(jobs) else {
            unreachable!()
        };
        assert_eq!(path, format!("/v1/twins/{TWIN}/topology"));
        let mut expected: Vec<_> = ids.iter().map(|d| ("around".into(), d.clone())).collect();
        expected.extend([
            ("hops".into(), "1".into()),
            ("layer".into(), "physical".into()),
        ]);
        assert_eq!(query, expected);
        let mut physical = a
            .topology
            .as_ref()
            .unwrap()
            .paths
            .as_ref()
            .unwrap()
            .nodes
            .iter()
            .map(|n| json!({"kind":"device","id":n.id,"device":n.device,"label":n.label}))
            .collect::<Vec<_>>();
        physical.push(json!({"kind":"device","id":"extra","device":"extra","label":"extra"}));
        let result = json!({
            "rsim_json":1, "kind":"topology", "topology":TWIN,
            "twin":{"id":TWIN,"base":TWIN,"layers":[]}, "level":"device",
            "layers":["physical"],"nodes":physical,"edges":[]
        });
        assert!(
            a.done(Done::Json {
                id,
                result: Ok(result)
            })
            .is_empty()
        );
        let view = a.topology.as_ref().unwrap();
        assert_eq!(view.crowded, count == MAX_DRAWN);
        assert_eq!(
            view.layout.as_ref().unwrap().cards.len(),
            (count + 1).min(MAX_DRAWN)
        );
        let mut drawn: Vec<_> = view
            .layout
            .as_ref()
            .unwrap()
            .cards
            .iter()
            .map(|c| c.id.clone())
            .collect();
        drawn.sort();
        let mut expected = ids.clone();
        if count < 300 {
            expected.insert(0, "extra".into());
        }
        assert_eq!(drawn, expected);
        assert_eq!(
            links_of(&a),
            ids.windows(2)
                .map(|p| link(&p[0], &p[1], LinkKind::Path))
                .collect::<Vec<_>>()
        );
        assert_eq!(a.error, None);
    }
}

#[test]
fn a_late_inline_drawing_cannot_replace_the_new_trace() {
    let (mut a, api) = started_trace(false);
    let mut late = request(&api, progressive(&mut a, &api));
    add_peer(&mut value(&mut late)["drawing"]);
    let current = request(&api, progressive(&mut a, &api));
    assert!(a.done(current).is_empty());
    assert!(a.done(late).is_empty());
    command(&mut a, &api, "topology");
    assert!(a.topology.as_ref().unwrap().issues.is_empty());
    assert!(!links_of(&a).iter().any(|(_, b, _)| b == "peer:external"));
}

#[test]
fn down_layers_apply_to_both_executions_and_link_checks_only() {
    let dir = folder("query-map-layer");
    fixture_store::write_triangle(&dir);
    let (mut a, api) = started_on(Local::with_store(&dir), false);
    command(&mut a, &api, "down r1:Ethernet1/1");
    let has_down = |params: &[(String, String)]| {
        params
            .iter()
            .any(|(k, v)| k == "down" && v == "r1:Ethernet1/1")
    };
    let post = only(a.command(TRIANGLE));
    assert!(matches!(&post, Job::Post{ query, .. } if has_down(query)));
    let steps = only(a.done(request(&api, post)));
    assert!(matches!(&steps, Job::Json{ query, .. } if has_down(query)));
    let full = only(a.done(request(&api, steps)));
    assert!(
        matches!(&full, Job::Json{ query, .. } if has_down(query) && query.contains(&("drawing".into(),"true".into())))
    );
    assert!(a.done(request(&api, full)).is_empty());
    let jobs = a.command("topology");
    assert_eq!(jobs.len(), 4);
    for job in jobs {
        let Job::Json { path, query, .. } = &job else {
            unreachable!()
        };
        assert_eq!(has_down(query), path.ends_with("/links/unique"));
        assert!(!path.contains("/queries/"));
        assert!(a.done(request(&api, job)).is_empty());
    }
    assert!(links_of(&a).contains(&link("r1", "r2", LinkKind::Down)));
}

#[test]
fn topology_permission_is_optional_for_full_traces() {
    let (mut a, api) = started_trace(false);
    let Job::Json { id, .. } = progressive(&mut a, &api) else {
        unreachable!()
    };
    let retry = only(a.done(Done::Json {
        id,
        result: Err(ApiError::Problem {
            status: 403,
            node_count: None,
            code: "forbidden".into(),
            title: "Forbidden".into(),
            detail: "drawing requires topology".into(),
        }),
    }));
    assert!(matches!(&retry, Job::Json{query,..} if query == &[("form".into(),"full".into())]));
    assert!(a.done(request(&api, retry)).is_empty());
    assert!(a.query.as_ref().unwrap().answer.as_ref().unwrap().full);
    assert_eq!(a.error, None);
}
