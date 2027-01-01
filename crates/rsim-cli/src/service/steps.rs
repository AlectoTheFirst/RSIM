//! Repeated explanations from one pinned execution.

use std::collections::HashMap;

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::json::{QueryJson, StepOut};
use rsim_contract::twin::TwinJson;
use rsim_engine::{Answer, BranchIndex, ReplyIndex, ReplyResult};

use super::{Execution, Request, StepRef, render_step};

/// The indexes borrow the original execution. A shared reply needs
/// one index for all its forward owners, built only when requested.
pub struct Steps<'a> {
    topology: &'a str,
    twin: &'a TwinJson,
    query: QueryJson,
    forward: BranchIndex<'a>,
    owners: ReplyIndex<'a>,
    reverse: HashMap<*const Answer, BranchIndex<'a>>,
}

impl Execution<'_> {
    pub fn steps(&self) -> Steps<'_> {
        let (topology, query) = match self.request {
            Request::Path(p) => (p.topology.as_str(), QueryJson::Path(Box::new(p.echo()))),
            Request::Set(s) => (s.topology.as_str(), QueryJson::Set(Box::new(s.echo()))),
        };
        Steps {
            topology,
            twin: &self.model.identity,
            query,
            forward: self.answer.branch_index(),
            owners: self.answer.reply_index(),
            reverse: HashMap::new(),
        }
    }
}

impl Steps<'_> {
    pub fn get(&mut self, at: StepRef) -> Result<StepOut, QueryError> {
        let count = |index: &BranchIndex<'_>| {
            index
                .checked_branch_count()
                .map_or_else(|| format!("more than {}", usize::MAX), |n| n.to_string())
        };
        let index: &BranchIndex<'_> = if let Some(owner) = at.reply_of {
            let Some(ReplyResult::Ran(reply)) =
                self.forward.get(owner).and_then(|b| self.owners.get(&b))
            else {
                return Err(QueryError::new(
                    ErrorCode::NoSuchStep,
                    format!(
                        "forward branch {owner} has no reply that ran; the answer has {} forward branches",
                        count(&self.forward)
                    ),
                ));
            };
            self.reverse
                .entry(std::ptr::from_ref(reply.as_ref()))
                .or_insert_with(|| reply.branch_index())
        } else {
            &self.forward
        };
        let branch = index.get(at.branch).ok_or_else(|| {
            QueryError::new(
                ErrorCode::NoSuchStep,
                format!(
                    "branch {} is not in the answer; the answer has {} branches",
                    at.branch,
                    count(index)
                ),
            )
        })?;
        render_step(&branch, at, self.topology, self.twin, self.query.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::PATH_RUNS;
    use serde_json::json;

    #[test]
    fn indexed_forward_and_shared_return_steps_use_one_execution() {
        let mut model = crate::model::load("leaf-spine").unwrap();
        model.twin = rsim_topologies::fan_stages(10, 2).build().unwrap();
        model.identity = TwinJson::builtin("fan-stages").unwrap();
        let fields = json!({"topology":"fan-stages","ingress":"r1/eth0","source.ip":"192.0.2.1","source.port":40000,"destination.ip":"198.51.100.1","destination.port":80,"network.transport":"tcp","reply":true});
        let input = crate::args::query(fields.as_object().unwrap(), &[]).unwrap();
        let before = PATH_RUNS.get();
        let execution = Request::Path(&input)
            .execute_with_run_limit(&model, 1)
            .unwrap();
        let mut index = execution.steps();
        let reverse = execution.answer.reply_of(0).unwrap();
        assert_eq!(execution.answer.branch_count(), 1024);
        assert_eq!(reverse.branch_count(), 1024);
        for (request, reply) in execution.answer.branches().zip(reverse.branches()) {
            for (branch, owner) in [(request, None), (reply, Some(0))] {
                let step = branch.steps.len() - 1;
                let output = index
                    .get(StepRef {
                        reply_of: owner,
                        branch: branch.index,
                        step,
                    })
                    .unwrap();
                assert_eq!(output.reply_of, owner);
                assert_eq!(output.branch, branch.index);
                assert_eq!(output.step, step);
                assert_eq!(output.twin, model.identity);
                assert_eq!(
                    serde_json::to_value(output.trace_step).unwrap(),
                    serde_json::to_value(crate::json::trace_step_json(step, branch.steps[step]))
                        .unwrap()
                );
            }
        }
        let last = index
            .get(StepRef {
                reply_of: Some(1023),
                branch: 0,
                step: 0,
            })
            .unwrap();
        assert_eq!(last.reply_of, Some(1023));
        assert_eq!(index.reverse.len(), 1);
        for at in [
            StepRef {
                reply_of: None,
                branch: 1024,
                step: 0,
            },
            StepRef {
                reply_of: Some(1024),
                branch: 0,
                step: 0,
            },
            StepRef {
                reply_of: Some(0),
                branch: 0,
                step: usize::MAX,
            },
        ] {
            assert_eq!(index.get(at).unwrap_err().code, ErrorCode::NoSuchStep);
        }
        assert_eq!(PATH_RUNS.get() - before, 1);
    }
}
