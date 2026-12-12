//! The build of a scenario on a held base against the full build.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use rsim_engine::Twin;
use rsim_ingest::bgp::SessionSections;
use rsim_ingest::estate::{self, Estate, Input, Reused, SectionHashes};
use rsim_ingest::scenario::Layer;

/// The scenario of `estate::assemble_scenario`. The build on a held base of
/// the same inputs must give the same error or the same estate.
#[allow(dead_code)]
pub fn assemble_scenario(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
) -> Result<Estate, String> {
    held_scenario(inputs, sessions, hashes, layers).map(|(e, _)| e)
}

/// [`assemble_scenario`] with the reuse of the build on a held base, or
/// `None` when the twin of the snapshot does not build.
#[allow(dead_code)]
pub fn held_scenario(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
) -> Result<(Estate, Option<Reused>), String> {
    let full = estate::assemble_scenario(inputs.clone(), sessions, hashes, layers);
    let snapshot = estate::assemble_with(inputs.clone(), sessions);
    let Ok(twin) = snapshot.builder.build() else {
        return full.map(|e| (e, None));
    };
    let base = estate::assemble_base(inputs.clone(), sessions, &twin);
    let on = estate::assemble_scenario_on(&base, &twin, inputs.clone(), sessions, hashes, layers);
    match (full, on) {
        (Err(a), Err(b)) => {
            assert_eq!(a, b, "the error of the build on a held base");
            Err(a)
        }
        (Ok(a), Ok(b)) => {
            assert_eq!(a.reused, Reused::default(), "the reuse of the full build");
            assert_eq!(b.reused.parsed, held_parse(&inputs, layers, &a));
            assert!(b.reused.summaries.is_subset(&b.reused.parsed));
            assert!(b.reused.lowered.is_subset(&b.reused.parsed));
            same(&a, &b, &twin);
            Ok((a, Some(b.reused)))
        }
        (a, b) => panic!(
            "the full build gives {:?} and the build on a held base gives {:?}",
            a.err(),
            b.err()
        ),
    }
}

/// The VyOS, NX-OS, IOS-XR and IOS-XE devices of `inputs` with a config
/// that the full build `full` reads and that no source layer edits.
fn held_parse(inputs: &[Input], layers: &[Layer], full: &Estate) -> BTreeSet<String> {
    let edited: BTreeSet<&str> = layers
        .iter()
        .filter_map(|l| match l {
            Layer::Source(p) => Some(p.target().0),
            _ => None,
        })
        .collect();
    inputs
        .iter()
        .filter_map(|i| match i {
            Input::Vyos { name, .. }
            | Input::Nxos { name, .. }
            | Input::Iosxr { name, .. }
            | Input::Iosxe { name, .. } => Some(name),
            _ => None,
        })
        .filter(|d| !edited.contains(d.as_str()))
        .filter(|d| {
            !full
                .notes
                .get(*d)
                .is_some_and(|n| n.iter().any(|t| t.starts_with("config not JSON")))
        })
        .cloned()
        .collect()
}

fn text(x: &impl Debug) -> String {
    format!("{x:?}")
}

/// Panics if the estate `on` of a build on a held base is not the estate
/// `full` of the full build. `base` is the twin of the base. Returns the
/// built twin of `on` when both builders succeed.
#[allow(dead_code)]
pub fn same(full: &Estate, on: &Estate, base: &Twin) -> Option<Twin> {
    macro_rules! field {
        ($($f:ident),*) => {
            $(assert_eq!(text(&full.$f), text(&on.$f), "the field {}", stringify!($f));)*
        };
    }
    field!(
        coverage,
        unread,
        notes,
        bgp,
        facts,
        seen,
        fabric,
        guests,
        mtu,
        guard,
        unguarded,
        ospf_guard,
        links,
        ospf_ports,
        ospf_active,
        bridge_ports,
        channels,
        vendors,
        previews,
        base,
        bgp_routing,
        control
    );
    let (full, on) = match (full.builder.clone().build(), on.builder.clone().build()) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(a), Err(b)) => {
            assert_eq!(text(&a), text(&b), "the build errors");
            return None;
        }
        (a, b) => panic!(
            "the twin of the full build: {:?}, on a held base: {:?}",
            a.err(),
            b.err()
        ),
    };
    let ids = |t: &Twin| -> Vec<String> { t.functions().map(|f| f.id().to_string()).collect() };
    assert_eq!(ids(&full), ids(&on), "the function identifiers");
    for (a, b) in full.functions().zip(on.functions()) {
        assert!(a.same(b.as_ref()) && b.same(a.as_ref()), "{}", a.id());
        assert_eq!(text(a), text(b), "{}", a.id());
    }
    assert_eq!(text(&full.attachments()), text(&on.attachments()));
    assert_eq!(text(&full.edge_interfaces()), text(&on.edge_interfaces()));
    let endpoints = |t: &Twin| text(&t.endpoints().collect::<Vec<_>>());
    assert_eq!(endpoints(&full), endpoints(&on));
    // A function of the base with the content of a function of the build
    // on the held base is that function.
    for id in on.not_shared_with(base) {
        let (Some(held), Some(new)) = (base.function(&id), on.function(&id)) else {
            continue;
        };
        assert!(!held.same(new.as_ref()), "{id} is not shared");
    }
    Some(on)
}
