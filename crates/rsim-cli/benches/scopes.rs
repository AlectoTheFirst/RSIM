//! Hold a query fixed while adding unrelated functions. Compare a grouped
//! suite with the same assertions executed separately on the same twin.

use std::hint::black_box;
use std::time::Instant;

use rsim_cli::{claims, model, suites};
use rsim_contract::{claim::ClaimArgs, suite::SuiteFile};
use serde_json::json;

#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn main() {
    run::report("scopes", false, false);
    let topology = "leaf-spine";
    let mut model = model::load(topology).unwrap();
    let query = json!({
        "source.ip": "10.1.0.10", "destination.ip": "10.2.0.10", "network.transport": "tcp",
        "source.port": 40000, "destination.port": 22
    });
    let assertions: Vec<_> = ["link-speed-duplex", "no-unknown", "path-mtu", "reachable"]
        .into_iter()
        .cycle()
        .take(16)
        .enumerate()
        .map(|(i, name)| json!({"name": i.to_string(), "claim": name, "query": query}))
        .collect();
    let suite: SuiteFile = serde_json::from_value(json!({
        "rsim_suite": 1, "name": "paths", "assertions": assertions
    }))
    .unwrap();
    let mut reference = None;
    for extra in [0, 128, 4096] {
        let mut builder = rsim_topologies::leaf_spine();
        if extra != 0 {
            let idle = rsim_topologies::fan_stages(extra, 2).build().unwrap();
            for f in idle.functions() {
                builder.add_arc(f.clone());
            }
        }
        model.twin = builder.build().unwrap();
        let run = |grouped: bool| {
            if grouped {
                suites::claims(topology, &model, &suite).unwrap()
            } else {
                suite
                    .assertions
                    .iter()
                    .map(|a| {
                        claims::run(
                            topology,
                            &model,
                            &ClaimArgs {
                                topology: topology.into(),
                                claim: a.claim.clone(),
                                query: a.query.clone(),
                                devices: a.devices.clone(),
                                min: a.min,
                            },
                        )
                        .unwrap()
                    })
                    .collect()
            }
        };
        let expected = serde_json::to_vec(&run(false)).unwrap();
        assert!(reference.get_or_insert_with(|| expected.clone()) == &expected);
        assert!(serde_json::to_vec(&run(true)).unwrap() == expected);
        for sample in 0..6 {
            for grouped in [sample % 2 == 0, sample % 2 == 1] {
                let start = Instant::now();
                let claims = black_box(run(grouped));
                let elapsed = start.elapsed();
                assert_eq!(claims.len(), suite.assertions.len());
                assert!(claims.iter().all(|c| !c.evidence.is_empty()));
                println!(
                    "functions={} assertions={} grouped={grouped} sample={sample} ns={} bytes={}",
                    model.function_count(),
                    claims.len(),
                    elapsed.as_nanos(),
                    expected.len()
                );
            }
        }
    }
}
