//! The portable scenario `rsim_scenario_spec: 1`: the layers of one
//! revision with no base, no revision list and no idempotency key.

use std::collections::BTreeMap;

use rsim_contract::error::QueryError;
use rsim_contract::scenario::{SPEC_LAYERS, SPEC_VERSION, ScenarioSpec, SpecLayer};

use crate::file::{
    Entry, File, Revision, Slot, check_base, check_name, description, edits, invalid, suites, title,
};

/// Refuses a portable scenario that [`File::from_spec`] cannot read.
pub fn check(spec: &ScenarioSpec) -> Result<(), QueryError> {
    if spec.rsim_scenario_spec != SPEC_VERSION {
        return Err(invalid(format!(
            "rsim_scenario_spec is {}, and this version reads {SPEC_VERSION}",
            spec.rsim_scenario_spec
        )));
    }
    check_name(&spec.name)?;
    description(spec.description.as_deref())?;
    suites(&spec.suites)?;
    if spec.layers.len() > SPEC_LAYERS {
        return Err(invalid(format!(
            "a scenario has at most {SPEC_LAYERS} layers"
        )));
    }
    for (n, l) in spec.layers.iter().enumerate() {
        let at = |e: QueryError| invalid(format!("layer {}: {}", n + 1, e.detail));
        title(l.title.as_deref()).map_err(at)?;
        edits(&l.edits).map_err(at)?;
    }
    Ok(())
}

impl File {
    /// The scenario of a portable scenario on the snapshot `base`. Its
    /// revision `r1` has the layers of the portable scenario.
    pub fn from_spec(spec: &ScenarioSpec, base: &str, author: &str) -> Result<File, QueryError> {
        check(spec)?;
        check_base(base)?;
        let mut file = File::create(&spec.name, base, author)?;
        file.describe(spec.description.as_deref(), Some(&spec.suites))?;
        let mut layers = Vec::with_capacity(spec.layers.len());
        for l in &spec.layers {
            let key = file.intern(Entry {
                title: title(l.title.as_deref())?,
                author: author.to_string(),
                edits: edits(&l.edits)?,
            });
            layers.push(Slot {
                key,
                enabled: l.enabled,
            });
        }
        file.revisions[0] = Revision {
            action: "import".into(),
            author: author.to_string(),
            base: base.to_string(),
            layers,
        };
        Ok(file)
    }

    /// Adds a revision with the action `action` on the snapshot `base`
    /// with the layers of `spec`, and takes the description and the suites
    /// of `spec`. False, with no change, if the newest revision has the
    /// base `base` and the layers of `spec` and the scenario has the
    /// description and the suites of `spec`. The name of `spec` is not
    /// read.
    pub fn sync_spec(
        &mut self,
        spec: &ScenarioSpec,
        base: &str,
        author: &str,
        action: &str,
    ) -> Result<bool, QueryError> {
        let mut spec = spec.clone();
        spec.name.clone_from(&self.name);
        let next = File::from_spec(&spec, base, author)?;
        let head = self.head();
        if self.revisions[head].base == base
            && self.description == next.description
            && self.suites == next.suites
            && self.to_spec(head).layers == spec.layers
        {
            return Ok(false);
        }
        self.description = next.description;
        self.suites = next.suites;
        let layers = next.revisions[0].layers.clone();
        for slot in &layers {
            if let Some(e) = next.pool.get(&slot.key) {
                self.pool
                    .entry(slot.key.clone())
                    .or_insert_with(|| e.clone());
            }
        }
        self.push(action.to_string(), author, base.to_string(), layers);
        Ok(true)
    }

    /// The portable scenario of the revision at the position `index`.
    pub fn to_spec(&self, index: usize) -> ScenarioSpec {
        ScenarioSpec {
            rsim_scenario_spec: SPEC_VERSION,
            name: self.name.clone(),
            description: self.description.clone(),
            suites: self.suites.clone(),
            layers: self.revisions[index]
                .layers
                .iter()
                .map(|slot| {
                    let e = self.entry(slot);
                    SpecLayer {
                        title: e.title.clone(),
                        enabled: slot.enabled,
                        edits: e.edits.clone(),
                    }
                })
                .collect(),
        }
    }

    /// A scenario file of another server as the scenario `name`, with no
    /// idempotency key.
    pub fn imported(mut self, name: Option<&str>) -> Result<File, QueryError> {
        self.check().map_err(invalid)?;
        if let Some(n) = name {
            check_name(n)?;
            self.name = n.to_string();
        }
        self.keys = BTreeMap::new();
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_contract::error::ErrorCode;
    use rsim_contract::scenario::EditIn;

    const BASE: &str = "snapshot-2026-11-22-140512";

    fn spec() -> ScenarioSpec {
        ScenarioSpec {
            rsim_scenario_spec: 1,
            name: "wan1-maintenance".into(),
            description: Some("Drain wan1".into()),
            suites: vec!["edge".into()],
            layers: vec![
                SpecLayer {
                    title: Some("drain".into()),
                    enabled: true,
                    edits: vec![EditIn::Macro {
                        text: "drain-device wan1".into(),
                    }],
                },
                SpecLayer {
                    title: None,
                    enabled: false,
                    edits: vec![EditIn::State {
                        text: "link-down r1:eth0".into(),
                    }],
                },
            ],
        }
    }

    #[test]
    fn a_portable_scenario_gives_one_revision_and_comes_back_the_same() {
        let f = File::from_spec(&spec(), BASE, "ann").unwrap();
        assert_eq!(f.revisions.len(), 1);
        assert_eq!(f.revisions[0].action, "import");
        assert_eq!(f.revisions[0].layers.len(), 2);
        assert!(!f.revisions[0].layers[1].enabled);
        assert_eq!(f.to_spec(0), spec());
        f.check().unwrap();
        let text = serde_json::to_string(&f.to_spec(0)).unwrap();
        let back: ScenarioSpec = serde_json::from_str(&text).unwrap();
        assert_eq!(back, spec());
    }

    #[test]
    fn a_portable_scenario_that_is_not_valid_is_refused() {
        let bad = |change: fn(&mut ScenarioSpec)| {
            let mut s = spec();
            change(&mut s);
            File::from_spec(&s, BASE, "ann").unwrap_err().code
        };
        assert_eq!(bad(|s| s.rsim_scenario_spec = 2), ErrorCode::InvalidQuery);
        assert_eq!(bad(|s| s.name = "A".into()), ErrorCode::InvalidQuery);
        assert_eq!(
            bad(|s| s.description = Some("x".repeat(1001))),
            ErrorCode::InvalidQuery
        );
        assert_eq!(
            bad(|s| s.suites = vec!["a b".into()]),
            ErrorCode::InvalidQuery
        );
        assert_eq!(
            bad(|s| s.suites = vec!["a".into(), "a".into()]),
            ErrorCode::InvalidQuery
        );
        assert_eq!(bad(|s| s.layers[0].edits.clear()), ErrorCode::InvalidQuery);
        assert_eq!(
            bad(|s| s.layers[0].edits = vec![EditIn::State {
                text: "drain-device wan1".into()
            }]),
            ErrorCode::InvalidQuery
        );
        assert_eq!(
            bad(|s| s.layers = vec![s.layers[0].clone(); 257]),
            ErrorCode::InvalidQuery
        );
        assert!(File::from_spec(&spec(), "not-a-snapshot", "ann").is_err());
    }

    #[test]
    fn a_sync_adds_a_revision_only_for_a_change() {
        let mut f = File::from_spec(&spec(), BASE, "ann").unwrap();
        assert!(!f.sync_spec(&spec(), BASE, "bob", "sync 1").unwrap());
        assert_eq!(f.revisions.len(), 1);

        let mut next = spec();
        next.name = "another-name".into();
        next.layers.pop();
        next.description = None;
        assert!(f.sync_spec(&next, BASE, "bob", "sync 2").unwrap());
        assert_eq!(f.name, "wan1-maintenance");
        assert_eq!(f.revisions.len(), 2);
        assert_eq!(f.revisions[1].action, "sync 2");
        assert_eq!(f.revisions[1].author, "bob");
        assert_eq!(f.description, None);
        assert_eq!(f.to_spec(1).layers, next.layers);
        assert_eq!(f.to_spec(0).layers, spec().layers);
        f.check().unwrap();

        let later = "snapshot-2026-11-23-140512";
        assert!(f.sync_spec(&next, later, "bob", "sync 3").unwrap());
        assert_eq!(f.revisions[2].base, later);
        let mut bad = next.clone();
        bad.layers[0].edits.clear();
        assert!(f.sync_spec(&bad, later, "bob", "sync 4").is_err());
        assert_eq!(f.revisions.len(), 3);
    }

    #[test]
    fn an_imported_file_takes_a_new_name_and_drops_its_keys() {
        let mut f = File::from_spec(&spec(), BASE, "ann").unwrap();
        f.remember(Some("k1"), "r");
        let g = f.clone().imported(Some("copy")).unwrap();
        assert_eq!(g.name, "copy");
        assert!(g.keys.is_empty());
        assert_eq!(g.pool, f.pool);
        assert!(f.imported(Some("Bad")).is_err());
    }
}
