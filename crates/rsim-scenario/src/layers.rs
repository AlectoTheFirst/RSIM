//! The layers of a revision for the build of a twin, and the outputs of a
//! scenario.

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::json::VERSION;
use rsim_contract::scenario::{
    EditIn, LayerOut, PatchOp, PreviewOut, RevisionOut, ScenarioBrief, ScenarioOut,
    UnhandledLineOut,
};
use rsim_contract::twin::{TwinJson, snapshot_second};
use rsim_ingest::scenario::{Layer, Preview, SourcePatch, StanzaOp, Step};

use crate::file::{File, Revision, etag};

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

impl Plan {
    /// The layers of the build of a revision.
    pub fn of(file: &File, revision: &Revision) -> Result<Plan, QueryError> {
        let mut plan = Plan {
            layers: Vec::new(),
            labels: Vec::new(),
            origin: Vec::new(),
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

/// The scenario at the revision at the position `index`, with the
/// revisions up to it. An edit shows as the text of its layer, which has
/// the hash of a config text and no config text.
pub fn out(
    file: &File,
    index: usize,
    previews: Option<Vec<PreviewOut>>,
) -> Result<ScenarioOut, QueryError> {
    let revision = &file.revisions[index];
    let mut layers = Vec::new();
    for (n, slot) in revision.layers.iter().enumerate() {
        let entry = file.entry(slot);
        let mut edits = Vec::new();
        for (k, e) in entry.edits.iter().enumerate() {
            let layer = edit(e).map_err(|t| {
                QueryError::new(
                    ErrorCode::ScenarioStore,
                    format!("{}: layer {} edit {}: {t}", file.name, n + 1, k + 1),
                )
            })?;
            edits.push(layer.text());
        }
        layers.push(LayerOut {
            layer: n + 1,
            title: entry.title.clone(),
            enabled: slot.enabled,
            author: entry.author.clone(),
            etag: etag(slot),
            edits,
        });
    }
    let mut revisions = Vec::new();
    for (n, r) in file.revisions[..=index].iter().enumerate() {
        revisions.push(RevisionOut {
            revision: format!("r{}", n + 1),
            action: r.action.clone(),
            author: r.author.clone(),
            base: r.base.clone(),
            twin: Plan::of(file, r)?.identity(&file.name, &r.base).id,
        });
    }
    Ok(ScenarioOut {
        rsim_json: VERSION,
        kind: ScenarioOut::KIND.into(),
        scenario: file.name.clone(),
        base: revision.base.clone(),
        revision: format!("r{}", index + 1),
        twin: Plan::of(file, revision)?.identity(&file.name, &revision.base),
        layers,
        revisions,
        previews,
        description: file.description.clone(),
        suites: file.suites.clone(),
        author: Some(revision.author.clone()),
        base_state: None,
        meta: Default::default(),
    })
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
        assert!(o.layers[1].edits[0].starts_with("merge-snippet r1/config "));
        let text = serde_json::to_string(&o).unwrap();
        assert!(!text.contains("secret-text"), "{text}");
        assert!(!text.contains("previews"), "{text}");
        let at = out(&f, 1, None).unwrap();
        assert_eq!((at.layers.len(), at.revisions.len()), (1, 2));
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
}
