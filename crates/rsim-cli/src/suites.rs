//! The guardrail suites: the suite store with the suite folder, which is
//! read and never written, and the run of a suite on a loaded twin.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use rsim_contract::claim::{self, ClaimArgs, ClaimOut, ClaimResult};
use rsim_contract::scenario::is_scenario_name;
use rsim_contract::suite::{
    self, AssertionOut, SUITE_VERSION, SuiteBrief, SuiteFile, SuiteOut, SuitesOut,
};

use crate::commands::Loaded;
use crate::error::{ErrorCode, QueryError};
use crate::json::VERSION;

fn invalid(detail: impl Into<String>) -> QueryError {
    QueryError::new(ErrorCode::InvalidSuite, detail)
}

/// Checks a suite: its version, its name, the names of its assertions and
/// their claims.
pub fn check(s: &SuiteFile) -> Result<(), String> {
    if s.rsim_suite != SUITE_VERSION {
        return Err(format!(
            "rsim_suite is {}, and this version reads {SUITE_VERSION}",
            s.rsim_suite
        ));
    }
    if !is_scenario_name(&s.name) {
        return Err(format!(
            "{:?} is not a suite name: 1 to 63 lower-case letters, digits and '-'",
            s.name
        ));
    }
    let mut names = BTreeSet::new();
    for a in &s.assertions {
        if a.name.is_empty() {
            return Err("an assertion has no name".into());
        }
        if !names.insert(a.name.as_str()) {
            return Err(format!("2 assertions have the name {}", a.name));
        }
        if claim::claim(&a.claim).is_none() {
            return Err(format!("assertion {}: {} is not a claim", a.name, a.claim));
        }
    }
    Ok(())
}

/// The suite of the text of a suite file. `at` is the path for the errors.
pub fn parse(text: &str, at: &str) -> Result<SuiteFile, QueryError> {
    let s: SuiteFile = serde_json::from_str(text).map_err(|e| invalid(format!("{at}: {e}")))?;
    check(&s).map_err(|e| invalid(format!("{at}: {e}")))?;
    Ok(s)
}

/// The suite of the file `path`.
pub fn read_file(path: &str) -> Result<SuiteFile, QueryError> {
    let text = std::fs::read_to_string(path).map_err(|e| invalid(format!("{path}: {e}")))?;
    parse(&text, path)
}

fn unknown(name: &str) -> QueryError {
    QueryError::new(ErrorCode::UnknownSuite, format!("no suite {name}"))
}

/// The suites by name.
pub trait SuiteStore: Send + Sync + std::fmt::Debug {
    /// The names of the suites, in order.
    fn names(&self) -> Result<Vec<String>, QueryError>;

    /// The suite `name`, or `unknown_suite`.
    fn read(&self, name: &str) -> Result<SuiteFile, QueryError>;

    /// True if [`SuiteStore::put`] and [`SuiteStore::delete`] write.
    fn writable(&self) -> bool {
        false
    }

    /// Writes the suite `suite` as `author`. True if the store had no
    /// suite of that name.
    fn put(&self, suite: &SuiteFile, _author: &str) -> Result<bool, QueryError> {
        Err(invalid(format!(
            "the suite store cannot write {}",
            suite.name
        )))
    }

    /// Removes the suite `name` as `author`. False if the store has no such
    /// suite.
    fn delete(&self, name: &str, _author: &str) -> Result<bool, QueryError> {
        Err(invalid(format!("the suite store cannot remove {name}")))
    }
}

/// A suite folder: one file `<name>.json` for each suite. It is read and
/// never written.
#[derive(Clone, Debug)]
pub struct SuiteFolder {
    path: PathBuf,
}

impl SuiteFolder {
    pub fn new(path: &str) -> SuiteFolder {
        SuiteFolder {
            path: PathBuf::from(path),
        }
    }
}

impl SuiteStore for SuiteFolder {
    /// The names of the suite files, in order. A folder that does not exist
    /// has none.
    fn names(&self) -> Result<Vec<String>, QueryError> {
        let at = self.path.display();
        let entries = match std::fs::read_dir(&self.path) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(invalid(format!("{at}: {e}"))),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| invalid(format!("{at}: {e}")))?;
            let name = entry.file_name();
            if let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".json"))
                && is_scenario_name(stem)
            {
                names.push(stem.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    fn read(&self, name: &str) -> Result<SuiteFile, QueryError> {
        if !is_scenario_name(name) {
            return Err(unknown(name));
        }
        let path = self.path.join(format!("{name}.json"));
        let at = path.display().to_string();
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(unknown(name)),
            Err(e) => return Err(invalid(format!("{at}: {e}"))),
        };
        let s = parse(&text, &at)?;
        if s.name != name {
            return Err(invalid(format!(
                "{at}: the file holds the suite {}",
                s.name
            )));
        }
        Ok(s)
    }
}

/// The suites of a suite store.
#[derive(Clone, Debug)]
pub struct Suites {
    store: Arc<dyn SuiteStore>,
}

impl Suites {
    /// The suites of the suite folder `path`.
    pub fn open(path: &str) -> Suites {
        Suites::with_store(Arc::new(SuiteFolder::new(path)))
    }

    pub fn with_store(store: Arc<dyn SuiteStore>) -> Suites {
        Suites { store }
    }

    /// The names of the suites, in order.
    pub fn names(&self) -> Result<Vec<String>, QueryError> {
        self.store.names()
    }

    /// The suite `name`.
    pub fn read(&self, name: &str) -> Result<SuiteFile, QueryError> {
        self.store.read(name)
    }

    /// True if the store writes suites.
    pub fn writable(&self) -> bool {
        self.store.writable()
    }

    /// Writes the suite `suite` after its check. True for a new suite.
    pub fn put(&self, suite: &SuiteFile, author: &str) -> Result<bool, QueryError> {
        check(suite).map_err(invalid)?;
        self.store.put(suite, author)
    }

    /// Removes the suite `name`.
    pub fn delete(&self, name: &str, author: &str) -> Result<(), QueryError> {
        if self.store.delete(name, author)? {
            Ok(())
        } else {
            Err(unknown(name))
        }
    }

    /// The suites `names`, or each suite of the store with `None`.
    pub fn select(&self, names: Option<&[String]>) -> Result<Vec<SuiteFile>, QueryError> {
        let all;
        let names = match names {
            Some(n) => n,
            None => {
                all = self.names()?;
                &all
            }
        };
        names.iter().map(|n| self.read(n)).collect()
    }

    /// The suites of the store.
    pub fn list(&self) -> Result<SuitesOut, QueryError> {
        let mut out = Vec::new();
        for name in self.names()? {
            let s = self.read(&name)?;
            out.push(SuiteBrief {
                suite: s.name,
                assertions: s.assertions.len(),
            });
        }
        Ok(SuitesOut::new(out))
    }
}

/// Validate before normalising aliases. An echo contains one protocol
/// even if a caller supplied conflicting names and numbers.
pub(crate) fn query(
    topology: &str,
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<(String, crate::QueryInput), QueryError> {
    let mut args = fields.clone();
    args.insert("topology".into(), topology.into());
    let input = crate::args::query(&args, &[])?;
    input.validate()?;
    let mut echo = input.echo();
    echo.reply = Some(input.reply.unwrap_or(true));
    let key = serde_json::to_string(&echo).expect("query echo serializes");
    Ok((key, input))
}

/// Evaluate each distinct path once on this snapshot. Only the derived
/// rows survive the last use of an answer. Return errors in suite order.
pub fn claims(topology: &str, t: &Loaded, s: &SuiteFile) -> Result<Vec<ClaimOut>, QueryError> {
    let mut groups = BTreeMap::new();
    for (i, a) in s.assertions.iter().enumerate() {
        // The ordinary evaluator reports invalid claims, scopes and queries
        // at their original position, with the original error priority.
        if a.devices.is_none()
            && let Some(q) = &a.query
            && claim::claim(&a.claim).is_some_and(|d| d.scopes.contains(&"query"))
            && let Ok((key, input)) = query(topology, q)
        {
            groups
                .entry(key)
                .or_insert_with(|| (input, Vec::new()))
                .1
                .push(i);
        }
    }
    let mut first: BTreeMap<_, _> = groups
        .into_values()
        .map(|(input, ids)| (ids[0], (input, ids)))
        .collect();
    let evaluate = |i: usize, path: Option<&crate::claims::PathScope<'_>>| {
        let a = &s.assertions[i];
        let args = ClaimArgs {
            topology: topology.to_string(),
            claim: a.claim.clone(),
            devices: a.devices.clone(),
            query: a.query.clone(),
            min: a.min,
        };
        crate::claims::evaluate(topology, t, &args, path)
    };
    let mut evaluated = BTreeMap::new();
    let mut out = Vec::with_capacity(s.assertions.len());
    for (i, a) in s.assertions.iter().enumerate() {
        let context = |mut e: QueryError| {
            e.detail = format!("suite {}, assertion {}: {}", s.name, a.name, e.detail);
            e
        };
        if let Some((input, ids)) = first.remove(&i) {
            let answer = crate::service::run(&input, t).map_err(context)?;
            let path = crate::claims::PathScope::new(t, &answer);
            for id in ids {
                evaluated.insert(id, evaluate(id, Some(&path)));
            }
        }
        out.push(
            evaluated
                .remove(&i)
                .unwrap_or_else(|| evaluate(i, None))
                .map_err(context)?,
        );
    }
    Ok(out)
}

/// The result of a suite from the claims of its assertions.
pub fn out(topology: &str, t: &Loaded, s: &SuiteFile, claims: Vec<ClaimOut>) -> SuiteOut {
    let assertions: Vec<AssertionOut> = s
        .assertions
        .iter()
        .zip(claims)
        .map(|(a, c)| AssertionOut {
            name: a.name.clone(),
            claim: a.claim.clone(),
            scope: c.scope,
            expect: a.expected(),
            claim_result: c.result,
            result: suite::judge(a.expected(), c.result),
            counts: c.counts,
            detail: c.detail,
            evidence: c
                .evidence
                .into_iter()
                .filter(|e| e.result != ClaimResult::Confirmed)
                .collect(),
        })
        .collect();
    SuiteOut {
        rsim_json: VERSION,
        kind: "suite".into(),
        topology: topology.to_string(),
        twin: t.identity.clone(),
        suite: s.name.clone(),
        result: suite::combine(assertions.iter().map(|a| a.result)),
        assertions,
    }
}

/// Runs a suite on a twin.
pub fn run(topology: &str, t: &Loaded, s: &SuiteFile) -> Result<SuiteOut, QueryError> {
    Ok(out(topology, t, s, claims(topology, t, s)?))
}

#[cfg(all(test, feature = "test-fixtures"))]
mod tests {
    use super::*;
    use crate::{claims::PATH_LOOKUPS, service::PATH_RUNS};
    use serde_json::json;

    fn mixed() -> SuiteFile {
        let query = json!({
            "source.ip":"10.1.0.10","destination.ip":"10.2.0.10",
            "network.transport":"tcp","source.port":40000,"destination.port":22
        });
        let mut alias = query.clone();
        alias.as_object_mut().unwrap().remove("network.transport");
        alias["network.iana_number"] = json!(6);
        alias["reply"] = json!(true);
        let mut forward = query.clone();
        forward["reply"] = json!(false);
        serde_json::from_value(json!({
            "rsim_suite": 1, "name": "mixed", "assertions": [
                {"name":"mtu","claim":"path-mtu","query":query,"min":1500},
                {"name":"device","claim":"link-speed-duplex","devices":["leaf1"]},
                {"name":"peers","claim":"bgp-peers-up","query":alias},
                {"name":"forward","claim":"reachable","query":forward},
                {"name":"all","claim":"link-speed-duplex"},
                {"name":"links","claim":"link-speed-duplex","query":query}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn query_groups_share_only_the_current_twin_and_keep_assertion_order() {
        let suite = mixed();
        let topology = "leaf-spine";
        let mut twin = crate::model::load(topology).unwrap();
        let (_, input) = query(topology, suite.assertions[0].query.as_ref().unwrap()).unwrap();
        let answer = crate::service::run(&input, &twin).unwrap();
        let mut ids = BTreeSet::new();
        answer.visit_steps(|s| {
            ids.insert(&s.function);
        });
        for (_, reply) in answer.forward_replies() {
            if let rsim_engine::ReplyResult::Ran(r) = reply {
                r.visit_steps(|s| {
                    ids.insert(&s.function);
                });
            }
        }
        assert!(ids.len() < twin.function_count());
        let link = crate::tables::twin_links(&twin)
            .into_iter()
            .find(|l| ids.contains(&l.function))
            .unwrap();
        let check = |t: &Loaded| {
            let runs = PATH_RUNS.get();
            let lookups = PATH_LOOKUPS.get();
            let actual = claims(topology, t, &suite).unwrap();
            assert_eq!(PATH_RUNS.get() - runs, 2);
            assert_eq!(PATH_LOOKUPS.get() - lookups, ids.len());
            for (a, got) in suite.assertions.iter().zip(&actual) {
                let expected = crate::claims::run(
                    topology,
                    t,
                    &ClaimArgs {
                        topology: topology.into(),
                        claim: a.claim.clone(),
                        query: a.query.clone(),
                        devices: a.devices.clone(),
                        min: a.min,
                    },
                )
                .unwrap();
                assert_eq!(
                    serde_json::to_value(got).unwrap(),
                    serde_json::to_value(expected).unwrap()
                );
            }
            actual
        };
        let before = check(&twin);
        assert!(!before[5].evidence.is_empty());
        assert!(before[4].evidence.len() > before[5].evidence.len());
        twin.mtu.insert(
            (link.device.unwrap(), link.interface),
            rsim_ingest::mtu::InterfaceMtu {
                bytes: 1300,
                span: rsim_core::SourceSpan::line("uplink", 9),
                layer: true,
            },
        );
        twin.identity = rsim_contract::twin::TwinJson::snapshot(2000);
        let after = check(&twin);
        assert_ne!(before[0].evidence, after[0].evidence);
        assert!(
            after[0]
                .evidence
                .iter()
                .any(|e| e.provenance.iter().any(|p| p.contains("uplink")))
        );
        assert_eq!(before[5].evidence, after[5].evidence);
    }

    #[test]
    fn a_later_invalid_alias_cannot_hide_an_earlier_error_or_reuse_an_answer() {
        let twin = crate::model::load("leaf-spine").unwrap();
        let mut suite = mixed();
        suite.assertions[2]
            .query
            .as_mut()
            .unwrap()
            .insert("network.transport".into(), json!("udp"));
        let error = claims("leaf-spine", &twin, &suite).unwrap_err();
        assert!(error.detail.contains("suite mixed, assertion peers"));
        assert!(error.detail.contains("different protocols"));
        suite.assertions[0].devices = Some(vec!["leaf1".into()]);
        let error = claims("leaf-spine", &twin, &suite).unwrap_err();
        assert!(error.detail.contains("suite mixed, assertion mtu"));
        assert!(error.detail.contains("give a query or devices"));
    }
}
