//! Reconcile reports after resolving interface aliases. All the rows
//! passed to a report belong to the same device, command and generation.

use std::collections::BTreeMap;

use rsim_core::SourceSpan;
use rsim_store::transport::{NxosLink, Observation};

/// The first row is the interface's usual source span. Keep additional
/// witnesses separate so they need not be contiguous in the capture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    pub admin_conflict: bool,
    pub oper_conflict: bool,
    pub other_rows: Vec<SourceSpan>,
}

impl Evidence {
    pub(crate) fn disputed(&self) -> bool {
        self.admin_conflict || self.oper_conflict
    }
}

pub(crate) struct Report<T> {
    pub span: SourceSpan,
    other_rows: Vec<SourceSpan>,
    pub fields: T,
}

impl<T: Default> Report<T> {
    pub fn row(rows: &mut BTreeMap<String, Self>, name: String, span: SourceSpan) -> &mut T {
        use std::collections::btree_map::Entry;
        let report = match rows.entry(name) {
            Entry::Vacant(e) => e.insert(Self {
                span,
                other_rows: Vec::new(),
                fields: T::default(),
            }),
            Entry::Occupied(e) => {
                let report = e.into_mut();
                report.other_rows.push(span);
                report
            }
        };
        &mut report.fields
    }

    pub fn finish(
        self,
        admin: Observation<bool>,
        oper: Observation<bool>,
    ) -> (SourceSpan, Evidence, T) {
        let evidence = Evidence {
            admin_conflict: admin == Observation::Conflict,
            oper_conflict: oper == Observation::Conflict,
            other_rows: self.other_rows,
        };
        (self.span, evidence, self.fields)
    }
}

#[derive(Default)]
pub(crate) struct SwitchFields {
    pub status: NxosLink,
    pub mode: Observation<String>,
}

/// A usable rate must be unique. Two disagreeing values and another
/// copy of the first are still a disagreement.
pub(crate) fn bandwidths(
    reports: impl IntoIterator<Item = (String, u64)>,
) -> BTreeMap<String, u64> {
    let mut totals: BTreeMap<_, Observation<u64>> = BTreeMap::new();
    for (name, value) in reports {
        totals.entry(name).or_default().record(value);
    }
    totals
        .into_iter()
        .filter_map(|(name, v)| Some((name, v.value()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{iosxe, iosxr, nxos};

    #[test]
    fn wire_reports_are_order_independent_per_field_after_alias_resolution() {
        let interface = "Ethernet1/1";
        let names = nxos::names::new([interface, "Ethernet1/2"]);
        let states = [None, Some("down"), Some("up"), Some("unknown")];
        for a in states {
            for b in states {
                for c in states {
                    let words = [a, b, c];
                    let up = words.contains(&Some("up"));
                    let down = words.contains(&Some("down"));
                    let expected = (up != down).then_some(up);
                    for xs in [[a, b, c], [c, b, a]] {
                        let mut rows =
                            vec![serde_json::json!({"interface":"Ethernet1/2","state":"up"})];
                        for (i, state) in xs.into_iter().enumerate() {
                            let name = if i == 1 { "Eth1/1" } else { interface };
                            rows.push(serde_json::json!({"interface":name,"state":state,"admin_state":"up","eth_mode":"trunk"}));
                        }
                        let v = serde_json::json!({"TABLE_interface":{"ROW_interface":rows}});
                        let sections = BTreeMap::from([(
                            "interfaces".into(),
                            (v.to_string().into_bytes(), "leaf/interfaces".into()),
                        )]);
                        let result = nxos::state::read(&sections, &names);
                        let row = &result.interfaces[interface];
                        assert_eq!(row.oper_up, expected, "{xs:?}");
                        assert_eq!(row.admin_up, Some(true));
                        assert_eq!(row.mode.as_deref(), Some("trunk"));
                        assert_eq!(row.evidence.oper_conflict, up && down);
                        assert_eq!(row.evidence.other_rows.len(), 2);
                        let control = &result.interfaces["Ethernet1/2"];
                        assert_eq!(control.admin_up, None);
                        assert_eq!(control.enabled(), Some(true));
                    }
                }
            }
        }
    }

    #[test]
    fn duplicate_router_reports_keep_both_witnesses_and_the_independent_fields() {
        for xr in [false, true] {
            let name = if xr {
                "GigabitEthernet0/0/0/1"
            } else {
                "GigabitEthernet0/0/1"
            };
            for states in [
                ["up", "down", "up"],
                ["down", "up", "down"],
                ["up"; 3],
                ["down"; 3],
            ] {
                let body: String = states
                    .into_iter()
                    .map(|state| format!("{name} is {state}, line protocol is {state}\n"))
                    .collect();
                let sections = BTreeMap::from([(
                    "interfaces".into(),
                    (body.into_bytes(), "router/interfaces".into()),
                )]);
                let state = if xr {
                    iosxr::state::read(&sections, &Default::default())
                } else {
                    iosxe::state::read(&sections, &Default::default()).l3
                };
                let rows = state.interfaces.unwrap().unwrap();
                let row = &rows[name];
                let agree = states[0] == states[1];
                assert_eq!(
                    row.oper_up,
                    agree.then_some(states[0] == "up"),
                    "{xr} {states:?}"
                );
                assert!(!row.admin_down && !row.evidence.admin_conflict);
                assert_eq!(row.evidence.oper_conflict, !agree);
                assert_eq!(row.evidence.other_rows.len(), 2);
                assert!(
                    row.evidence
                        .other_rows
                        .iter()
                        .all(|other| other.first_line > row.span.first_line)
                );
            }
        }
    }

    #[test]
    fn one_conflicting_bandwidth_never_overrides_another_by_order() {
        for numbers in [[10, 20, 10], [20, 10, 20], [10, 10, 20], [10; 3], [20; 3]] {
            let mut rows = vec![("independent".to_owned(), 30)];
            rows.extend(numbers.map(|n| ("uplink".to_owned(), n)));
            let result = bandwidths(rows);
            assert_eq!(
                result.get("uplink").copied(),
                numbers
                    .iter()
                    .all(|n| *n == numbers[0])
                    .then_some(numbers[0])
            );
            assert_eq!(result["independent"], 30);
        }
    }
}
