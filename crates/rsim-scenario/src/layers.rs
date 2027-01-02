//! The layers of a revision for the build of a twin, and the outputs of a
//! scenario.

use rsim_contract::blast::ScenarioView;
use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::json::VERSION;
use rsim_contract::scenario::{
    EditIn, LayerOut, PatchOp, PreviewOut, RevisionOut, ScenarioBrief, ScenarioOut,
    UnhandledLineOut,
};
use rsim_contract::twin::{LayerHash, TwinJson, snapshot_second};
use rsim_ingest::scenario::{Layer, Preview, SourcePatch, StanzaOp, Step};

use crate::file::{File, Revision, Slot, etag};

/// The enabled edits of a revision, in order, as the layers of a build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub layers: Vec<Layer>,
    /// The label of each layer in its spans: `<n>` for the edit of the
    /// layer `n` of the revision, and `<n>.<k>` for the edit `k` of a
    /// layer with 2 or more edits. The numbers start at 1 and count the
    /// layers that are not enabled.
    pub labels: Vec<String>,
    /// The number of the layer and of the edit of each layer of the build.
    pub origin: Vec<(usize, usize)>,
    // Trailing disabled slots still occupy positions in the revision.
    slots: usize,
    // Revision metadata belongs to the selected plan, outside the cache key
    // of the network model shared by revisions with identical enabled edits.
    selected: Option<ScenarioView>,
}

/// The layer of the text of an edit of the kind `kind`.
fn of_text(text: &str, kind: &str) -> Result<Layer, String> {
    let layer = Layer::parse(text)?;
    if layer.plane() != kind {
        return Err(format!("{text:?} is an edit of the kind {}", layer.plane()));
    }
    Ok(layer)
}

/// The layer of the engine of an edit.
pub fn edit(e: &EditIn) -> Result<Layer, String> {
    let layer = match e {
        EditIn::State { text } => of_text(text, "state")?,
        EditIn::Semantic { text } => of_text(text, "semantic")?,
        EditIn::Macro { text } => of_text(text, "macro")?,
        EditIn::ReplaceSection {
            device,
            section,
            base_hash,
            text,
        } => Layer::Source(SourcePatch::ReplaceSection {
            device: device.clone(),
            section: section.clone(),
            base_blob_hash: base_hash.clone(),
            text: text.clone(),
        }),
        EditIn::MergeSnippet {
            device,
            section,
            text,
        } => Layer::Source(SourcePatch::MergeSnippet {
            device: device.clone(),
            section: section.clone(),
            text: text.clone(),
        }),
        EditIn::AddDevice {
            device,
            vendor,
            text,
        } => Layer::Source(SourcePatch::AddDevice {
            device: device.clone(),
            vendor: vendor.clone(),
            text: text.clone(),
        }),
        EditIn::PatchStanza {
            device,
            section,
            path,
            op,
            text,
        } => {
            let op = match (op, text) {
                (PatchOp::Delete, None) => StanzaOp::Delete,
                (PatchOp::Delete, Some(_)) => return Err("delete takes no text".into()),
                (PatchOp::Set, Some(t)) => StanzaOp::Set(t.clone()),
                (PatchOp::InsertBefore, Some(t)) => StanzaOp::InsertBefore(t.clone()),
                (PatchOp::InsertAfter, Some(t)) => StanzaOp::InsertAfter(t.clone()),
                (_, None) => return Err("the operation needs a text".into()),
            };
            Layer::Source(SourcePatch::PatchStanza {
                device: device.clone(),
                section: section.clone(),
                path: path
                    .iter()
                    .map(|s| Step {
                        key: s.key.clone(),
                        index: s.index.unwrap_or(0),
                    })
                    .collect(),
                op,
            })
        }
    };
    layer.check()?;
    Ok(layer)
}

/// A named prefix and the distinct positions reserved for a simultaneous
/// failure. Preview and execution use the same positions and labels.
pub struct SweepPlan<'a> {
    prefix: &'a Plan,
    failures: Vec<FailureOrigin>,
}

struct FailureOrigin {
    slot: usize,
    label: String,
}

fn invalid_plan() -> QueryError {
    QueryError::new(ErrorCode::Internal, "inconsistent scenario sweep plan")
}

impl SweepPlan<'_> {
    /// Bind the targets in the order chosen by the topology selector.
    pub fn member(&self, failures: Vec<Layer>) -> Result<Plan, QueryError> {
        use rsim_ingest::scenario::StateOp;
        if failures.len() != self.failures.len()
            || failures
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != failures.len()
        {
            return Err(invalid_plan());
        }
        let mut plan = self.prefix.clone();
        for (layer, origin) in failures.into_iter().zip(&self.failures) {
            if !matches!(&layer, Layer::State(StateOp::LinkDown { .. })) {
                return Err(invalid_plan());
            }
            plan.layers.push(layer);
            plan.labels.push(origin.label.clone());
            plan.origin.push((origin.slot, 1));
            plan.slots = origin.slot;
        }
        Ok(plan)
    }
}

impl Plan {
    /// Bind the plan and public revision number from the same store read.
    /// The selected file may contain only one revision even at a later head.
    pub fn selected(view: &crate::history::View) -> Result<Self, QueryError> {
        let revision = view.file.revisions.first().ok_or_else(|| {
            QueryError::new(
                ErrorCode::ScenarioStore,
                "missing selected scenario revision",
            )
        })?;
        let mut plan = Self::of(&view.file, revision)?;
        plan.selected = Some(ScenarioView {
            scenario: view.file.name.clone(),
            revision: format!("r{}", view.number),
            origin: view.meta.origin,
            layers_total: revision.layers.len(),
            disabled_layers: revision
                .layers
                .iter()
                .enumerate()
                .filter_map(|(i, slot)| (!slot.enabled).then_some(i + 1))
                .collect(),
        });
        Ok(plan)
    }

    pub fn scenario_view(&self) -> Option<&ScenarioView> {
        self.selected.as_ref()
    }

    /// Allocate the generated origins once, even for a count-only preview.
    pub fn sweep(&self, depth: usize) -> Result<SweepPlan<'_>, QueryError> {
        let mut used: std::collections::BTreeSet<_> = self.labels.iter().cloned().collect();
        if self.layers.len() != self.origin.len()
            || self.labels.len() != self.layers.len()
            || used.len() != self.layers.len()
            || depth == 0
        {
            return Err(invalid_plan());
        }
        let mut failures = Vec::new();
        for number in 1..=depth {
            let slot = self.slots.checked_add(number).ok_or_else(invalid_plan)?;
            let mut label = format!("sweep.{slot}");
            while !used.insert(label.clone()) {
                label.insert(0, '_');
            }
            failures.push(FailureOrigin { slot, label });
        }
        Ok(SweepPlan {
            prefix: self,
            failures,
        })
    }

    /// The layers of the build of a revision.
    pub fn of(file: &File, revision: &Revision) -> Result<Plan, QueryError> {
        let mut plan = Plan {
            layers: Vec::new(),
            labels: Vec::new(),
            origin: Vec::new(),
            slots: revision.layers.len(),
            selected: None,
        };
        for (n, slot) in revision.layers.iter().enumerate() {
            if !slot.enabled {
                continue;
            }
            let edits = &file.entry(slot).edits;
            for (k, e) in edits.iter().enumerate() {
                let layer = edit(e).map_err(|t| {
                    QueryError::new(
                        ErrorCode::ScenarioStore,
                        format!("{}: layer {} edit {}: {t}", file.name, n + 1, k + 1),
                    )
                })?;
                plan.layers.push(layer);
                plan.labels.push(if edits.len() == 1 {
                    (n + 1).to_string()
                } else {
                    format!("{}.{}", n + 1, k + 1)
                });
                plan.origin.push((n + 1, k + 1));
            }
        }
        Ok(plan)
    }

    /// The identity of the twin of the scenario `name` on the snapshot
    /// `base` with the layers of the plan.
    pub fn identity(&self, name: &str, base: &str) -> TwinJson {
        let second = snapshot_second(base).unwrap_or(0);
        self.identity_at(name, second * 1000)
    }

    /// [`Plan::identity`] with the time of the snapshot in milliseconds
    /// since the Unix epoch.
    pub fn identity_at(&self, name: &str, time_ms: u64) -> TwinJson {
        let texts = self.layers.iter().map(Layer::text).collect();
        TwinJson::named(time_ms, name, &self.labels, texts)
    }

    /// The previews of a build of the plan, with the number of the layer
    /// and of the edit of each one.
    pub fn previews(&self, previews: &[Preview]) -> Vec<PreviewOut> {
        previews
            .iter()
            .filter_map(|p| {
                let (layer, edit) = *self.origin.get(p.layer.checked_sub(1)?)?;
                Some(PreviewOut {
                    layer,
                    edit,
                    device: p.device.clone(),
                    stanzas_added: p.stanzas_added.clone(),
                    stanzas_modified: p.stanzas_modified.clone(),
                    stanzas_removed: p.stanzas_removed.clone(),
                    unhandled_lines: p
                        .unhandled_lines
                        .iter()
                        .map(|u| UnhandledLineOut {
                            line: u.line,
                            path: u.path.clone(),
                        })
                        .collect(),
                    impact_domains: p
                        .impact_domains
                        .iter()
                        .map(|d| d.name().to_string())
                        .collect(),
                })
            })
            .collect()
    }
}

/// Work needed to project a stored history. A displayed layer's text is
/// independent of its position. The label in its twin ID is positional.
#[derive(Debug, Default)]
pub struct ReplayWork {
    pub revisions: usize,
    pub shared_slots: usize,
    pub folded_slots: usize,
    pub rendered_entries: usize,
}

#[derive(Default)]
struct History<'a> {
    texts: std::collections::BTreeMap<&'a str, Vec<String>>,
    work: ReplayWork,
}

impl<'a> History<'a> {
    fn texts(&mut self, file: &File, slot: &'a Slot, n: usize) -> Result<&[String], QueryError> {
        use std::collections::btree_map::Entry;
        let texts = match self.texts.entry(&slot.key) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                let mut texts = Vec::new();
                for (k, input) in file.entry(slot).edits.iter().enumerate() {
                    let layer = edit(input).map_err(|detail| {
                        QueryError::new(
                            ErrorCode::ScenarioStore,
                            format!("{}: layer {} edit {}: {detail}", file.name, n + 1, k + 1),
                        )
                    })?;
                    texts.push(layer.text());
                }
                self.work.rendered_entries += 1;
                e.insert(texts)
            }
        };
        Ok(texts)
    }

    /// Keep a hash per slot of the previous revision only. Compare the
    /// exact ordered prefix, including disabled slots and their positions.
    fn revisions(&mut self, file: &'a File, index: usize) -> Result<Vec<RevisionOut>, QueryError> {
        let mut previous: &[Slot] = &[];
        let mut hashes = vec![LayerHash::default()];
        let mut revisions = Vec::with_capacity(index + 1);
        for (i, r) in file.revisions[..=index].iter().enumerate() {
            let shared = previous
                .iter()
                .zip(&r.layers)
                .take_while(|(a, b)| a == b)
                .count();
            self.work.shared_slots += shared;
            self.work.revisions += 1;
            hashes.truncate(shared + 1);
            let mut hash = hashes[shared];
            for (n, slot) in r.layers.iter().enumerate().skip(shared) {
                self.work.folded_slots += 1;
                if slot.enabled {
                    let texts = self.texts(file, slot, n)?;
                    for (k, text) in texts.iter().enumerate() {
                        let label = if texts.len() == 1 {
                            (n + 1).to_string()
                        } else {
                            format!("{}.{}", n + 1, k + 1)
                        };
                        hash.push(&label, text);
                    }
                }
                hashes.push(hash);
            }
            revisions.push(RevisionOut {
                revision: format!("r{}", i + 1),
                action: r.action.clone(),
                author: r.author.clone(),
                base: r.base.clone(),
                twin: hash.id(&r.base, &file.name),
            });
            previous = &r.layers;
        }
        Ok(revisions)
    }
}

pub(crate) fn summaries(file: &File, index: usize) -> Result<Vec<RevisionOut>, QueryError> {
    History::default().revisions(file, index)
}

/// Find a requested revision without rebuilding each historical plan.
pub fn revision_for(file: &File, base: &str, hash: &str) -> Result<Option<usize>, QueryError> {
    let id = format!("{base}~{}~{hash}", file.name);
    let mut history = History::default();
    Ok(history
        .revisions(file, file.head())?
        .iter()
        .rposition(|r| r.twin == id))
}

/// The scenario at the revision at the position `index`, with the
/// revisions up to it. An edit shows as the text of its layer, which has
/// the hash of a config text and no config text.
pub fn out(
    file: &File,
    index: usize,
    previews: Option<Vec<PreviewOut>>,
) -> Result<ScenarioOut, QueryError> {
    out_with_work(file, index, previews).map(|(out, _)| out)
}

/// Render the revision and report exactly which parts of its history
/// needed parsing and hashing. The counters never enter the stored file.
pub fn out_with_work(
    file: &File,
    index: usize,
    previews: Option<Vec<PreviewOut>>,
) -> Result<(ScenarioOut, ReplayWork), QueryError> {
    let mut history = History::default();
    let revision = &file.revisions[index];
    let mut layers = Vec::new();
    for (n, slot) in revision.layers.iter().enumerate() {
        let entry = file.entry(slot);
        let edits = history.texts(file, slot, n)?.to_vec();
        layers.push(LayerOut {
            layer: n + 1,
            title: entry.title.clone(),
            enabled: slot.enabled,
            author: entry.author.clone(),
            etag: etag(slot),
            edits,
        });
    }
    let revisions = history.revisions(file, index)?;
    let mut twin = TwinJson::snapshot(snapshot_second(&revision.base).unwrap_or_default() * 1000);
    twin.id.clone_from(&revisions[index].twin);
    twin.layers = layers
        .iter()
        .filter(|l| l.enabled)
        .flat_map(|l| l.edits.iter().cloned())
        .collect();
    Ok((
        ScenarioOut {
            rsim_json: VERSION,
            kind: ScenarioOut::KIND.into(),
            scenario: file.name.clone(),
            base: revision.base.clone(),
            revision: format!("r{}", index + 1),
            twin,
            layers,
            revisions,
            previews,
            description: file.description.clone(),
            suites: file.suites.clone(),
            author: Some(revision.author.clone()),
            base_state: None,
            meta: Default::default(),
        },
        history.work,
    ))
}

/// The scenario at its newest revision, for a list.
pub fn brief(file: &File) -> Result<ScenarioBrief, QueryError> {
    let head = &file.revisions[file.head()];
    Ok(ScenarioBrief {
        scenario: file.name.clone(),
        base: head.base.clone(),
        revision: format!("r{}", file.head() + 1),
        twin: Plan::of(file, head)?.identity(&file.name, &head.base).id,
        layers: head.layers.len(),
        description: file.description.clone(),
        suites: file.suites.clone(),
        author: Some(head.author.clone()),
        base_state: None,
        meta: Default::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_contract::scenario::{LayerChange, LayerIn, PathStep};

    const BASE: &str = "snapshot-2026-11-22-140512";

    fn file() -> File {
        let mut f = File::create("dc-move", BASE, "ann").unwrap();
        let one = LayerIn {
            title: Some("drain".into()),
            enabled: None,
            edits: vec![EditIn::State {
                text: "link-down r1:eth0".into(),
            }],
        };
        let two = LayerIn {
            title: None,
            enabled: None,
            edits: vec![
                EditIn::MergeSnippet {
                    device: "r1".into(),
                    section: "config".into(),
                    text: "interface eth1\n  secret-text\n".into(),
                },
                EditIn::PatchStanza {
                    device: "r2".into(),
                    section: "config".into(),
                    path: vec![PathStep {
                        key: "interface eth1".into(),
                        index: None,
                    }],
                    op: PatchOp::Delete,
                    text: None,
                },
            ],
        };
        f.add_layer("ann", &one).unwrap();
        f.add_layer("ann", &two).unwrap();
        f
    }

    #[test]
    fn generated_positions_follow_disabled_slots_and_cannot_shadow_a_user_label() {
        let f = file();
        let mut rev = f.revisions[2].clone();
        rev.layers[1].enabled = false;
        let mut prefix = Plan::of(&f, &rev).unwrap();
        prefix.labels[0] = "sweep.3".into();
        let pair = prefix.sweep(2).unwrap();
        let down = |n| Layer::link_down_on(format!("r{n}"), "eth0".into());
        let plan = pair.member(vec![down(1), down(2)]).unwrap();
        assert_eq!(plan.labels, ["sweep.3", "_sweep.3", "sweep.4"]);
        assert_eq!(plan.origin, [(1, 1), (3, 1), (4, 1)]);
        assert_eq!(plan.layers[0], prefix.layers[0]);
        assert_eq!(plan, pair.member(vec![down(1), down(2)]).unwrap());
        assert!(pair.member(vec![down(1), down(1)]).is_err());
        assert!(pair.member(vec![down(2)]).is_err());
        let mut broken = plan;
        broken.labels[2] = broken.labels[0].clone();
        assert!(broken.sweep(1).is_err());
    }

    #[test]
    fn the_labels_count_the_layers_that_are_not_enabled() {
        let mut f = file();
        let p = Plan::of(&f, &f.revisions[2]).unwrap();
        assert_eq!(p.labels, ["1", "2.1", "2.2"]);
        assert_eq!(p.origin, [(1, 1), (2, 1), (2, 2)]);
        let tag = etag(&f.revisions[2].layers[0]);
        let off = LayerChange {
            enabled: Some(false),
            ..Default::default()
        };
        f.change_layer("ann", 1, &tag, &off).unwrap();
        let q = Plan::of(&f, &f.revisions[3]).unwrap();
        assert_eq!(q.labels, ["2.1", "2.2"]);
        assert_eq!(q.layers, p.layers[1..]);
        assert_ne!(
            p.identity("dc-move", BASE).id,
            q.identity("dc-move", BASE).id
        );
        // A layer that is not enabled is not in the identifier.
        let tag = etag(&f.revisions[3].layers[0]);
        let other = LayerChange {
            title: Some("other".into()),
            edits: Some(vec![EditIn::State {
                text: "device-down r9".into(),
            }]),
            ..Default::default()
        };
        f.change_layer("ann", 1, &tag, &other).unwrap();
        let r = Plan::of(&f, &f.revisions[4]).unwrap();
        assert_eq!(r.identity("dc-move", BASE), q.identity("dc-move", BASE));
    }

    #[test]
    fn the_output_of_a_scenario_has_no_config_text() {
        let f = file();
        let o = out(&f, 2, None).unwrap();
        assert_eq!(o.revision, "r3");
        assert_eq!(o.revisions.len(), 3);
        assert_eq!(o.twin.id, o.revisions[2].twin);
        assert_eq!(o.layers[0].edits, ["link-down r1:eth0"]);
        let hash = blake3::hash(b"interface eth1\n  secret-text\n");
        assert_eq!(o.layers[1].edits.len(), 2);
        assert_eq!(
            o.layers[1].edits[0],
            format!("merge-snippet r1/config {hash}")
        );
        let digest = o.layers[1].edits[1]
            .strip_prefix("patch-stanza r2/config ")
            .unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        let text = serde_json::to_string(&o).unwrap();
        assert!(!text.contains("secret-text"), "{text}");
        assert!(!text.contains("previews"), "{text}");
        let at = out(&f, 1, None).unwrap();
        assert_eq!((at.layers.len(), at.revisions.len()), (1, 2));
        assert_eq!(at.revisions, o.revisions[..2]);
        assert_eq!(at.layers, o.layers[..1]);
        assert_eq!(at.twin.id, at.revisions[1].twin);
        for response in [&o, &at] {
            let json = serde_json::to_value(response).unwrap();
            assert!(json.get("previews").is_none());
            assert!(!json.to_string().contains("interface eth1"));
        }
        assert_eq!(brief(&f).unwrap().twin, o.twin.id);
    }

    #[test]
    fn an_add_device_edit_is_a_layer_with_the_hash_of_its_vendor_and_text() {
        let device = |vendor: &str, text: &str| EditIn::AddDevice {
            device: "r4".into(),
            vendor: vendor.into(),
            text: text.into(),
        };
        let layer = edit(&device("nxos", "hostname r4\n")).unwrap();
        assert_eq!(layer.summary(), "add-device r4/config");
        assert!(layer.text().starts_with("add-device r4/config "));
        assert_ne!(
            layer.text(),
            edit(&device("iosxe", "hostname r4\n")).unwrap().text()
        );
        assert!(edit(&device("a b", "hostname r4\n")).is_err());
    }

    #[test]
    fn a_text_edit_is_a_layer_of_the_plane_of_its_kind() {
        let state = |text: &str| EditIn::State { text: text.into() };
        let semantic = |text: &str| EditIn::Semantic { text: text.into() };
        let macro_of = |text: &str| EditIn::Macro { text: text.into() };
        assert_eq!(edit(&state("device-down r1")).unwrap().plane(), "state");
        let cost = "ospf-cost r1:eth0 10";
        assert_eq!(edit(&semantic(cost)).unwrap().text(), cost);
        assert_eq!(edit(&macro_of("drain-device r1")).unwrap().plane(), "macro");
        assert_eq!(
            edit(&state(cost)).unwrap_err(),
            "\"ospf-cost r1:eth0 10\" is an edit of the kind semantic"
        );
        assert_eq!(
            edit(&semantic("drain-device r1")).unwrap_err(),
            "\"drain-device r1\" is an edit of the kind macro"
        );
        assert!(edit(&macro_of("device-down r1")).is_err());
        assert!(edit(&macro_of("fail-site fra")).is_err());
    }

    #[test]
    fn a_patch_operation_with_the_wrong_text_is_refused() {
        let patch = |op, text: Option<&str>| EditIn::PatchStanza {
            device: "r1".into(),
            section: "config".into(),
            path: vec![PathStep {
                key: "a".into(),
                index: Some(1),
            }],
            op,
            text: text.map(str::to_string),
        };
        assert!(edit(&patch(PatchOp::Delete, Some("x"))).is_err());
        assert!(edit(&patch(PatchOp::Set, None)).is_err());
        assert!(edit(&patch(PatchOp::InsertAfter, Some("x"))).is_ok());
        assert!(edit(&patch(PatchOp::Delete, None)).is_ok());
    }

    #[test]
    fn replay_folds_only_the_changed_suffix_and_matches_each_complete_plan() {
        let mut f = file();
        let layer = LayerIn {
            title: None,
            enabled: None,
            edits: vec![EditIn::State {
                text: "link-down r1:eth0".into(),
            }],
        };
        for _ in 0..128 {
            f.add_layer("ann", &layer).unwrap();
        }
        let mut history = History::default();
        history.revisions(&f, f.head()).unwrap();
        assert_eq!(history.work.rendered_entries, 3);
        assert_eq!(history.work.folded_slots, 130);
        assert!(history.work.shared_slots > 8000);
        let tag = etag(&f.revisions[f.head()].layers[0]);
        f.delete_layer("ann", 1, &tag).unwrap();
        f.rebase("ann", "snapshot-2026-11-22-140513", &[]).unwrap();
        f.revert("ann", "r3").unwrap();
        let f: File = serde_json::from_slice(&serde_json::to_vec(&f).unwrap()).unwrap();
        let shown = out(&f, f.head(), None).unwrap();
        assert_eq!(f.revisions.len(), 134);
        assert_eq!(shown.revisions.len(), f.revisions.len());
        for (i, (r, expected)) in f.revisions.iter().zip(&shown.revisions).enumerate() {
            assert_eq!(expected.revision, format!("r{}", i + 1));
            assert_eq!(expected.action, r.action);
            assert_eq!(expected.author, r.author);
            assert_eq!(expected.base, r.base);
            let plan = Plan::of(&f, r).unwrap();
            assert_eq!(expected.twin, plan.identity(&f.name, &r.base).id);
        }
        assert_eq!(shown.twin, replayed_identity(&f, 2));
    }

    fn replayed_identity(f: &File, n: usize) -> TwinJson {
        let r = &f.revisions[n];
        Plan::of(f, r).unwrap().identity(&f.name, &r.base)
    }
}
