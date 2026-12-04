//! The blast radius and the sweep of the link failures of a scenario with
//! an added trunk, on the demo store.

use std::path::{Path, PathBuf};

use rsim_cli::blast::{self, Layers, Selector};
use rsim_cli::commands::{self, Loaded};
use rsim_cli::{SetInput, args};
use rsim_ingest::scenario::{Layer, SourcePatch};
use serde_json::json;

#[path = "../../rsim-cli/tests/support/fixture_store.rs"]
mod fixture_store;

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

#[test]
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
    // With the first uplink down, the ingress of 2 hosts is not known.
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
    // The 4 paths of each of the 2 hosts, and the branch with no ingress.
    assert_eq!(
        (lost.paths.added, lost.paths.removed, lost.paths.changed),
        (1, 8, 0)
    );

    // A second run gives the same bytes.
    let again = blast::radius(&input(), &twin, &base, None).unwrap();
    assert_eq!(text(&again), text(&radius));
    assert_eq!(text(&sweep().unwrap()), text(&o));
}
