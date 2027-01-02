//! The build of a scenario on a held base against the full build.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::time::{Duration, Instant};

use rsim_core::Prefix;
use rsim_engine::{Answer, ReplyResult, Twin};
use rsim_functions::Fib;
use rsim_ingest::bgp::SessionSections;
use rsim_ingest::estate::{self, Estate, Input, Reused, SectionHashes};
use rsim_ingest::scenario::Layer;
use rsim_routing::InstalledSource;
use rsim_store::{Snapshot, Store};

/// The scenario of `estate::assemble_scenario`. The build on a held base of
/// the same inputs must give the same error or the same estate.
#[allow(dead_code)]
pub fn assemble_scenario(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
) -> Result<Estate, String> {
    builds(inputs, sessions, hashes, layers, None).map(|(full, _)| full)
}

/// As with assemble_scenario, check both builds. A no-op or inverse edit
/// can leave a source unchanged even though a layer targeted it.
pub fn assemble_scenario_with_changes(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
    changed: &[&str],
) -> Result<Estate, String> {
    let expected = changed.iter().map(|name| (*name).to_owned()).collect();
    builds(inputs, sessions, hashes, layers, Some(&expected)).map(|(full, _)| full)
}

/// Build an independent snapshot from expected final configuration bytes,
/// then the full and held scenarios. Supply only changed devices. The
/// reference retains every observation and bypasses patching and preview.
/// Use this for source edits where the same runtime state applies.
pub fn source_scenario(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
    changed: BTreeMap<String, Vec<u8>>,
) -> [Estate; 3] {
    let mut edited = inputs.clone();
    let mut expected = BTreeSet::new();
    for input in &mut edited {
        let (name, config) = match input {
            Input::Vyos { name, config, .. }
            | Input::Nxos { name, config, .. }
            | Input::Iosxr { name, config, .. }
            | Input::Iosxe { name, config, .. } => (name, config),
            _ => continue,
        };
        if let Some(bytes) = changed.get(name) {
            assert!(config != bytes, "unchanged reference source for {name}");
            config.clone_from(bytes);
            expected.insert(name.clone());
        }
    }
    assert_eq!(expected.len(), changed.len(), "missing source device");
    let reference = estate::assemble_with(edited, sessions);
    let (full, held) = builds(inputs, sessions, hashes, layers, Some(&expected)).unwrap();
    [reference, full, held]
}

fn require_snapshot(snapshot: Estate) -> Twin {
    snapshot
        .builder
        .build()
        .expect("incremental comparison requires a valid snapshot")
}

/// A successful comparison always has a reuse report, including zero hits.
/// Tests for a broken snapshot must exercise the snapshot builder directly.
#[allow(dead_code)]
pub fn held_scenario(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
) -> Result<(Estate, Option<Reused>), String> {
    builds(inputs, sessions, hashes, layers, None).map(|(_, held)| {
        let reused = held.reused.clone();
        (held, Some(reused))
    })
}

/// For fixtures whose ordered edits restore some or all original sources.
pub fn held_scenario_with_changes(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
    changed: &[&str],
) -> Result<(Estate, Option<Reused>), String> {
    let expected = changed.iter().map(|name| (*name).to_owned()).collect();
    builds(inputs, sessions, hashes, layers, Some(&expected)).map(|(_, held)| {
        let reused = held.reused.clone();
        (held, Some(reused))
    })
}

fn builds(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
    changed: Option<&BTreeSet<String>>,
) -> Result<(Estate, Estate), String> {
    let full = estate::assemble_scenario(inputs.clone(), sessions, hashes, layers);
    let snapshot = estate::assemble_with(inputs.clone(), sessions);
    let twin = require_snapshot(snapshot);
    let base = estate::assemble_base(inputs.clone(), sessions, &twin).unwrap();
    let on = estate::assemble_scenario_on(&base, &twin, inputs.clone(), sessions, hashes, layers);
    match (full, on) {
        (Err(a), Err(b)) => {
            assert_eq!(a, b, "the error of the build on a held base");
            Err(a)
        }
        (Ok(a), Ok(b)) => {
            // The input fixture specifies the edited devices. A fixture with
            // an inverse or a no-op supplies its final set explicitly.
            let targets = layers
                .iter()
                .filter_map(|layer| match layer {
                    Layer::Source(p) => Some(p.target().0.to_owned()),
                    _ => None,
                })
                .collect::<BTreeSet<_>>();
            let expected = changed.unwrap_or(&targets);
            assert_reuse(&a, &b, &inputs, expected);
            assert!(
                expected.is_subset(&targets),
                "expected an edit to an untargeted device"
            );
            same(&a, &b, &twin).expect("both scenario twins must build");
            Ok((a, b))
        }
        (a, b) => panic!(
            "the full build gives {:?} and the build on a held base gives {:?}",
            a.err(),
            b.err()
        ),
    }
}

fn assert_reuse(full: &Estate, held: &Estate, inputs: &[Input], expected: &BTreeSet<String>) {
    assert_eq!(&full.source_changes, expected, "full source edits");
    assert_eq!(&held.source_changes, expected, "held source edits");
    assert_eq!(
        full.reused,
        Reused::default(),
        "the reuse of the full build"
    );
    assert_eq!(
        held.reused.parsed,
        held_parse(inputs, expected),
        "held parse reuse"
    );
    assert!(held.reused.summaries.is_subset(&held.reused.parsed));
    assert!(held.reused.lowered.is_subset(&held.reused.parsed));
}

/// The VyOS, NX-OS, IOS-XR and IOS-XE devices of `inputs` with a config
/// that the full build reads unchanged after all layers. An edit followed
/// by its inverse restores both the source and eligibility for reuse.
fn held_parse(inputs: &[Input], changed: &BTreeSet<String>) -> BTreeSet<String> {
    inputs
        .iter()
        .filter_map(|i| match i {
            // Invalid VyOS JSON cannot enter the parse cache. Warnings on
            // an otherwise valid document do not affect its eligibility.
            Input::Vyos { name, config, .. } if rsim_ingest::read_json(config).is_ok() => {
                Some(name)
            }
            Input::Nxos { name, .. } | Input::Iosxr { name, .. } | Input::Iosxe { name, .. } => {
                Some(name)
            }
            _ => None,
        })
        .filter(|d| !changed.contains(*d))
        .cloned()
        .collect()
}

/// Costs of a successful differential comparison. Formatting includes
/// production of Debug strings. Comparison includes dropping them.
#[derive(Default, Debug)]
pub struct Comparison {
    pub formatting: Duration,
    pub construction: Duration,
    pub comparison: Duration,
    pub formatted_bytes: usize,
}

impl Comparison {
    fn text(&mut self, x: &impl Debug) -> String {
        let start = Instant::now();
        let value = format!("{x:?}");
        self.formatting += start.elapsed();
        self.formatted_bytes += value.len();
        value
    }
}

/// Panics if the estate `on` of a build on a held base is not the estate
/// `full` of the full build. `base` is the twin of the base. Returns the
/// built twin of `on` when both builders succeed.
#[allow(dead_code)]
pub fn same(full: &Estate, on: &Estate, base: &Twin) -> Option<Twin> {
    same_measured(full, on, base).map(|(twin, _)| twin)
}

/// Runs the assertions of [`same`] and separates formatting, building both
/// twins and the rest of the comparison. A pair of errors has no measurement.
pub fn same_measured(full: &Estate, on: &Estate, base: &Twin) -> Option<(Twin, Comparison)> {
    let total = Instant::now();
    let mut cost = Comparison::default();
    macro_rules! field {
        ($($f:ident),*) => {
            $(assert_eq!(cost.text(&full.$f), cost.text(&on.$f), "the field {}", stringify!($f));)*
        };
    }
    field!(
        coverage,
        unread,
        unread_sections,
        validation,
        notes,
        bgp,
        bgp_coverage,
        facts,
        seen,
        cable_guard,
        fabric,
        guests,
        mtu,
        guard,
        unguarded,
        ospf_guard,
        links,
        ospf_ports,
        ospf_active,
        ospf_contradicted,
        bridge_ports,
        channels,
        member_links,
        channel_min_links,
        vendors,
        previews,
        source_changes,
        base,
        bgp_routing,
        control
    );
    let start = Instant::now();
    let twins = (full.builder.clone().build(), on.builder.clone().build());
    cost.construction = start.elapsed();
    let (full, on) = match twins {
        (Ok(a), Ok(b)) => (a, b),
        (Err(a), Err(b)) => {
            assert_eq!(cost.text(&a), cost.text(&b), "the build errors");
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
        assert_eq!(cost.text(a), cost.text(b), "{}", a.id());
    }
    assert_eq!(cost.text(&full.attachments()), cost.text(&on.attachments()));
    assert_eq!(
        cost.text(&full.edge_interfaces()),
        cost.text(&on.edge_interfaces())
    );
    let mut endpoints = |t: &Twin| cost.text(&t.endpoints().collect::<Vec<_>>());
    assert_eq!(endpoints(&full), endpoints(&on));
    // A function of the base with the content of a function of the build
    // on the held base is that function.
    for id in on.not_shared_with(base) {
        let (Some(held), Some(new)) = (base.function(&id), on.function(&id)) else {
            continue;
        };
        assert!(!held.same(new.as_ref()), "{id} is not shared");
    }
    cost.comparison = total.elapsed() - cost.construction - cost.formatting;
    Some((on, cost))
}

/// Compare one device and VRF from two calls to `install_with_sources`.
/// Inspect the installed groups directly to retain next-hop multiplicity.
pub fn same_routes(
    expected: &(Fib, BTreeMap<Prefix, InstalledSource>),
    actual: &(Fib, BTreeMap<Prefix, InstalledSource>),
) {
    assert_eq!(expected.1, actual.1, "selected sources");
    let (a, b) = (&expected.0, &actual.0);
    assert_eq!(a.len(), b.len());
    for (x, y) in a.ordered().zip(b.ordered()) {
        assert_eq!(x.prefix, y.prefix);
        assert_eq!(x.kind, y.kind, "{}", x.prefix);
        assert_eq!(x.group, y.group, "forwarding group for {}", x.prefix);
        assert_eq!(a.guard(&x.prefix), b.guard(&y.prefix), "{}", x.prefix);
        assert!(x.spans().eq(y.spans()), "route spans for {}", x.prefix);
    }
    assert!(a.same_routes(b), "table coverage or computed prefixes");
}

/// Resolve the expected filename for a synthetic section independently in
/// each store. Check the entire blob before using its abbreviated name.
pub fn stored_source(
    store: &Store,
    snapshot: &Snapshot,
    device: &str,
    section: &str,
    bytes: &[u8],
) -> String {
    let entry = snapshot.devices[device].section(section).unwrap();
    let hash = store.keys().hash(bytes);
    assert_eq!(entry.blob, Some(hash), "{device}/{section}");
    assert!(
        store.read_blob(&hash).unwrap() == bytes,
        "{device}/{section}"
    );
    format!("{device}/{section}@{}", &hash.to_string()[..12])
}

/// Compare the owners of each reply without depending on node numbers
/// across builds. A shared terminal has one entry for all of its walks.
fn reply_owners(answer: &Answer) -> Vec<Vec<usize>> {
    let mut slots = BTreeMap::new();
    let mut owners = vec![Vec::new(); answer.replies.len()];
    for (index, reply) in answer.replies.iter().enumerate() {
        let old = slots.insert((reply.run, reply.end), index);
        assert!(old.is_none(), "duplicate reply for a terminal");
    }
    for branch in answer.branches() {
        let slot = branch.end.and_then(|end| slots.get(&(branch.run, end)));
        assert_eq!(
            slot.is_some(),
            matches!(branch.verdict, rsim_core::Verdict::Deliver(_)),
            "reply for branch {}",
            branch.index
        );
        if let Some(&slot) = slot {
            owners[slot].push(branch.index);
        }
    }
    assert!(owners.iter().all(|v| !v.is_empty()), "unowned reply");
    owners
}

/// Require a reply or explicit refusal for each delivered terminal.
/// Use this for queries with automatic replies enabled.
pub fn assert_reply_coverage(answer: &Answer) {
    reply_owners(answer);
}

pub fn same_path(full: &Answer, held: &Answer) {
    assert_eq!(full.mode, rsim_engine::Mode::Path);
    same_answer(full, held);
}

/// Compare small path or set queries in a fresh arena. An import fault
/// would otherwise make distinct packet sets compare empty. Preserve raw
/// session state, including any requests outside the branch.
pub fn same_answer(full: &Answer, held: &Answer) {
    compare_answer(full, held, true);
}

/// Queries which explicitly disabled replies must have no associations.
pub fn same_answer_without_replies(full: &Answer, held: &Answer) {
    compare_answer(full, held, false);
}

pub fn same_path_without_replies(full: &Answer, held: &Answer) {
    assert_eq!(full.mode, rsim_engine::Mode::Path);
    same_answer_without_replies(full, held);
}

fn compare_answer(full: &Answer, held: &Answer, replies: bool) {
    use rsim_core::{SetArena, TraceStep};
    assert_eq!(full.mode, held.mode);
    let arena = &SetArena::standalone();
    assert_eq!(
        full.input.copy_to(arena),
        held.input.copy_to(arena),
        "answer input"
    );
    assert_eq!(full.runs.len(), held.runs.len());
    for (a, b) in full.runs.iter().zip(&held.runs) {
        assert_eq!(a.ingress, b.ingress, "run ingress");
        assert_eq!(a.assumption, b.assumption, "run assumption");
        assert_eq!(a.input.copy_to(arena), b.input.copy_to(arena));
        assert_eq!(
            a.checked_branch_count(),
            b.checked_branch_count(),
            "run branch count"
        );
    }
    assert_eq!(full.summary.len(), held.summary.len());
    for (a, b) in full.summary.iter().zip(&held.summary) {
        assert_eq!(a.summary, b.summary);
        assert_eq!(a.packets.copy_to(arena), b.packets.copy_to(arena));
    }
    assert_eq!(
        full.checked_branch_count().unwrap(),
        held.checked_branch_count().unwrap()
    );
    assert_eq!(full.replies.len(), held.replies.len(), "reply count");
    for (a, b) in full.branches().zip(held.branches()) {
        assert_eq!((a.run, a.index), (b.run, b.index));
        let expected = full.runs[a.run].return_regions(a.end);
        let actual = held.runs[b.run].return_regions(b.end);
        assert_eq!(expected.len(), actual.len(), "return regions");
        for ((target, packets), (other, copied)) in expected.iter().zip(actual) {
            assert_eq!(target, other, "return target of a region");
            assert_eq!(
                packets.copy_to(arena),
                copied.copy_to(arena),
                "originals and their matching replies"
            );
        }
        assert_eq!(
            full.runs[a.run].return_target(a.end),
            held.runs[b.run].return_target(b.end),
            "return target of branch {}",
            a.index
        );
        assert_eq!(a.verdict, b.verdict);
        let context = |branch: &rsim_core::Context| {
            use rsim_core::{Attr, SessionMatch};
            let mut ctx = branch.clone();
            if let Attr::Known(SessionMatch::New { entry } | SessionMatch::Untracked { entry }) =
                &mut ctx.session
            {
                *entry = entry.copy_to(arena);
            }
            ctx
        };
        assert_eq!(context(a.ctx), context(b.ctx));
        assert_eq!(a.state.copy_to(arena), b.state.copy_to(arena));
        assert_eq!(a.packets.copy_to(arena), b.packets.copy_to(arena));
        assert_eq!(a.delay, b.delay);
        assert_eq!(a.mtu, b.mtu);
        assert_eq!(a.steps.len(), b.steps.len());
        let step = |s: &TraceStep| TraceStep {
            input: s.input.copy_to(arena),
            output: s.output.copy_to(arena),
            ..s.clone()
        };
        for (x, y) in a.steps.iter().zip(&b.steps) {
            assert_eq!(x.provenance, y.provenance, "step provenance");
            assert_eq!(step(x), step(y));
        }
    }
    if replies {
        assert_eq!(reply_owners(full), reply_owners(held), "reply owners");
    } else {
        assert!(
            full.replies.is_empty() && held.replies.is_empty(),
            "unexpected nested or disabled reply"
        );
    }
    for (a, b) in full.replies.iter().zip(&held.replies) {
        match (&a.result, &b.result) {
            (ReplyResult::Ran(x), ReplyResult::Ran(y)) => same_answer_without_replies(x, y),
            (ReplyResult::NotRun(x), ReplyResult::NotRun(y)) => assert_eq!(x, y),
            _ => panic!("reply execution differs"),
        }
    }
    assert_eq!(arena.fault(), None, "path comparison fault");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "incremental comparison requires a valid snapshot")]
    fn broken_bases_are_not_successful_comparisons() {
        let mut base = estate::assemble_with(vec![], &BTreeMap::new());
        base.builder
            .reject_routing_limit("synthetic resource refusal");
        require_snapshot(base);
    }

    #[test]
    fn zero_hits_still_require_the_held_build() {
        let (_, report) =
            held_scenario(vec![], &BTreeMap::new(), &SectionHashes::default(), &[]).unwrap();
        assert!(report.unwrap().parsed.is_empty());
        let (_root, dir) = crate::fixture_store::temporary();
        let store = Store::open_read(dir.join("store"), crate::fixture_store::keys(&dir)).unwrap();
        let (reader, snapshot) = store.pinned_snapshot(None).unwrap().unwrap();
        let (inputs, _) = estate::inputs(&reader, &snapshot).unwrap();
        let (held, reuse) =
            held_scenario(inputs, &BTreeMap::new(), &SectionHashes::default(), &[]).unwrap();
        assert_eq!(held.reused.parsed, BTreeSet::from(["r1".to_owned()]));
        assert_eq!(reuse.as_ref(), Some(&held.reused));
    }

    #[test]
    fn parse_reuse_is_independent_of_warning_wording() {
        let input = |name: &str, bytes: &[u8]| Input::Vyos {
            name: name.into(),
            file: format!("{name}/config"),
            config: bytes.to_vec(),
            collected: Default::default(),
        };
        let inputs = [input("r1", br#"{"interfaces":{}}"#), input("r2", b"{")];
        let (mut full, mut held) = builds(
            inputs.to_vec(),
            &BTreeMap::new(),
            &SectionHashes::default(),
            &[],
            None,
        )
        .unwrap();
        assert_eq!(held.reused.parsed, BTreeSet::from(["r1".to_owned()]));
        for (warning, invalid) in [
            ("a section is missing", "config not JSON"),
            (
                "config not JSON in a historical snapshot",
                "invalid document",
            ),
        ] {
            full.notes.insert("r1".into(), vec![warning.into()]);
            full.notes.insert("r2".into(), vec![invalid.into()]);
            assert_reuse(&full, &held, &inputs, &BTreeSet::new());
        }
        held.reused.parsed.clear();
        evidence::rejected("held parse reuse", || {
            assert_reuse(&full, &held, &inputs, &BTreeSet::new());
        });
    }

    #[test]
    fn unread_sections_and_channel_thresholds_are_part_of_the_result() {
        let empty = || estate::assemble_with(vec![], &BTreeMap::new());
        let twin = empty().builder.build().unwrap();
        assert!(same(&empty(), &empty(), &twin).is_some());
        for change in 0..2 {
            let mut changed = empty();
            if change == 0 {
                changed
                    .unread_sections
                    .entry("r1".into())
                    .or_default()
                    .insert("routes".into());
            } else {
                changed
                    .channel_min_links
                    .insert(("r1".into(), "Po1".into()), 2);
            }
            let field = ["the field unread_sections", "the field channel_min_links"][change];
            super::evidence::rejected(field, || {
                same(&empty(), &changed, &twin);
            });
        }
    }
}

#[cfg(test)]
mod evidence;
