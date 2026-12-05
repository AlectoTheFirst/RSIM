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
