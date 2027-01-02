//! Execute a validated request against one pinned model. The transports
//! own authentication, selection of models and encoding of the response.
use crate::error::{ErrorCode, QueryError};
use crate::{QueryInput, SetInput, model::Loaded};
use rsim_contract::json::{
    AclValidationJson, AnswerJson, CompactTraceOut, FullResult, PathAnswerOut, QueryJson,
    SetAnswerOut, StepOut, VERSION,
};
use rsim_contract::twin::TwinJson;
use rsim_engine::{Answer, BranchView, ExecOptions, Executor, Twin};

mod steps;
pub use steps::Steps;

/// Borrow the validated input for all views of a single interaction.
#[derive(Clone, Copy)]
pub enum Request<'a> {
    Path(&'a QueryInput),
    Set(&'a SetInput),
}

/// The engine answer and the model used to produce it stay together.
pub struct Execution<'a> {
    pub model: &'a Loaded,
    request: Request<'a>,
    pub answer: Answer,
}

impl<'a> Request<'a> {
    pub fn execute(self, model: &'a Loaded) -> Result<Execution<'a>, QueryError> {
        self.execute_with_run_limit(model, ExecOptions::default().max_runs)
    }

    /// Keep a set and all its reply owners together under an explicit
    /// preparation limit. This changes neither the node and branch limits
    /// nor the default service budget. Inspect refusals in the answer.
    pub fn execute_with_run_limit(
        self,
        model: &'a Loaded,
        max_runs: usize,
    ) -> Result<Execution<'a>, QueryError> {
        let options = ExecOptions {
            max_runs,
            ..ExecOptions::default()
        };
        let answer = self.run(model, options)?;
        Ok(Execution {
            model,
            request: self,
            answer,
        })
    }

    pub(crate) fn run(self, twin: &Twin, options: ExecOptions) -> Result<Answer, QueryError> {
        let query = match self {
            Request::Path(input) => {
                #[cfg(test)]
                PATH_RUNS.set(PATH_RUNS.get() + 1);
                input.to_query(twin)?
            }
            Request::Set(input) => input.to_query(twin)?,
        };
        Executor::with_options(twin, options)
            .run(&query)
            .map_err(|e| crate::error::from_exec(&e))
    }
}

impl Execution<'_> {
    pub fn full(&self) -> Result<FullResult, QueryError> {
        Ok(self.result(crate::json::try_answer_json(&self.answer)?))
    }

    pub fn compact(&self) -> Result<CompactTraceOut, QueryError> {
        let (answer, trace) = crate::json::compact_answer(&self.answer)?;
        Ok(crate::json::compact_envelope(self.result(answer), trace))
    }

    fn result(&self, answer: AnswerJson) -> FullResult {
        match self.request {
            Request::Path(p) => FullResult::Path(Box::new(path_json(p, self.model, answer))),
            Request::Set(s) => FullResult::Set(Box::new(set_json(s, self.model, answer))),
        }
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static PATH_RUNS:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};
}

/// Runs the query on the twin and gives the engine answer.
pub fn run(input: &QueryInput, twin: &Twin) -> Result<Answer, QueryError> {
    Request::Path(input).run(twin, ExecOptions::default())
}

pub fn path(input: &QueryInput, twin: &Loaded) -> Result<PathAnswerOut, QueryError> {
    let answer = run(input, twin)?;
    path_output(input, twin, &answer)
}

/// Render a path from the same execution used for the path drawing.
pub fn path_output(
    input: &QueryInput,
    twin: &Loaded,
    answer: &Answer,
) -> Result<PathAnswerOut, QueryError> {
    Ok(path_json(
        input,
        twin,
        crate::json::try_answer_json(answer)?,
    ))
}

fn acl_notes<'a>(
    notes: &mut Vec<String>,
    checks: &[AclValidationJson],
    replies: impl Iterator<Item = (usize, &'a [AclValidationJson])>,
) {
    let mut add = |check: &AclValidationJson, branch: Option<usize>| {
        let leg = match (branch, check.unlisted_reply) {
            (Some(i), _) => format!(" Reply of branch {i}."),
            (_, Some(i)) => format!(" Unlisted reply {i}."),
            _ => String::new(),
        };
        notes.push(format!(
            "IPv4 ACL {} on {} {} {}.{leg} Configured {}. Observed {}. Check {}.",
            check.list,
            check.device,
            check.interface.as_deref().unwrap_or_default(),
            check.direction.as_deref().unwrap_or_default(),
            check.configured.as_deref().unwrap_or_default(),
            check.observed.as_deref().unwrap_or_default(),
            check.fields.join(", ")
        ));
    };
    for check in checks {
        add(check, None);
    }
    for (branch, checks) in replies {
        for check in checks {
            add(check, Some(branch));
        }
    }
}

pub(crate) fn answer_notes(mut notes: Vec<String>, answer: &AnswerJson) -> Vec<String> {
    acl_notes(
        &mut notes,
        &answer.acl_validation,
        answer.replies.iter().filter_map(|r| {
            Some((
                r.forward_branch,
                r.answer.as_ref()?.acl_validation.as_slice(),
            ))
        }),
    );
    notes
}

fn path_json(input: &QueryInput, twin: &Loaded, answer: AnswerJson) -> PathAnswerOut {
    PathAnswerOut {
        rsim_json: VERSION,
        kind: "path_answer".into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        query: input.echo(),
        notes: answer_notes(input.notes(), &answer),
        answer,
    }
}

/// The answer of a path query in a brief form, with no description of the
/// packet sets of the trace steps.
pub fn path_brief(
    input: &QueryInput,
    twin: &Loaded,
    form: rsim_contract::args::Form,
) -> Result<rsim_contract::json::PathBriefOut, QueryError> {
    let answer = run(input, twin)?;
    let answer = crate::json::try_brief_json(&answer, form)?;
    let mut notes = input.notes();
    acl_notes(
        &mut notes,
        &answer.acl_validation,
        answer.replies.iter().filter_map(|r| {
            Some((
                r.forward_branch,
                r.answer.as_ref()?.acl_validation.as_slice(),
            ))
        }),
    );
    Ok(rsim_contract::json::PathBriefOut {
        rsim_json: VERSION,
        kind: "path_brief".into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        form,
        query: input.echo(),
        notes,
        answer,
    })
}

/// The answer of a set query in a brief form.
pub fn set_brief(
    input: &SetInput,
    twin: &Loaded,
    form: rsim_contract::args::Form,
) -> Result<rsim_contract::json::SetBriefOut, QueryError> {
    let answer = run_set(input, twin)?;
    Ok(rsim_contract::json::SetBriefOut {
        rsim_json: VERSION,
        kind: "set_brief".into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        form,
        query: input.echo(),
        answer: crate::json::try_brief_json(&answer, form)?,
    })
}

/// The indexes of one trace step. With `reply_of`, `branch` and `step` are
/// indexes in the reply of that forward branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepRef {
    pub reply_of: Option<usize>,
    pub branch: usize,
    pub step: usize,
}

/// Runs the set query on the twin and gives the engine answer.
pub fn run_set(input: &SetInput, twin: &Twin) -> Result<Answer, QueryError> {
    Request::Set(input).run(twin, ExecOptions::default())
}

pub fn set(input: &SetInput, twin: &Loaded) -> Result<SetAnswerOut, QueryError> {
    let answer = run_set(input, twin)?;
    set_output(input, twin, &answer)
}

/// Render a set from the same execution used for the path drawing.
pub fn set_output(
    input: &SetInput,
    twin: &Loaded,
    answer: &Answer,
) -> Result<SetAnswerOut, QueryError> {
    Ok(set_json(input, twin, crate::json::try_answer_json(answer)?))
}

fn set_json(input: &SetInput, twin: &Loaded, answer: AnswerJson) -> SetAnswerOut {
    SetAnswerOut {
        rsim_json: VERSION,
        kind: "set_answer".into(),
        topology: input.topology.clone(),
        twin: twin.identity.clone(),
        query: input.echo(),
        answer,
    }
}

/// Runs the query again and gives one trace step of the answer.
pub fn explain(input: &QueryInput, at: StepRef, twin: &Loaded) -> Result<StepOut, QueryError> {
    let forward = run(input, twin)?;
    step_of(
        &forward,
        at,
        &input.topology,
        &twin.identity,
        QueryJson::Path(Box::new(input.echo())),
    )
}

/// Runs the set query again and gives one trace step of the answer.
pub fn explain_set(input: &SetInput, at: StepRef, twin: &Loaded) -> Result<StepOut, QueryError> {
    let forward = run_set(input, twin)?;
    step_of(
        &forward,
        at,
        &input.topology,
        &twin.identity,
        QueryJson::Set(Box::new(input.echo())),
    )
}

fn step_of(
    forward: &Answer,
    at: StepRef,
    topology: &str,
    twin: &TwinJson,
    query: QueryJson,
) -> Result<StepOut, QueryError> {
    let no_such = |d: String| QueryError::new(ErrorCode::NoSuchStep, d);
    let count = |a: &Answer| {
        a.checked_branch_count()
            .map_or_else(|| format!("more than {}", usize::MAX), |n| n.to_string())
    };
    let answer: &Answer = match at.reply_of {
        None => forward,
        Some(n) => forward.reply_of(n).ok_or_else(|| {
            no_such(format!(
                "forward branch {n} has no reply that ran; the answer has {} forward branches",
                count(forward)
            ))
        })?,
    };
    let branch = answer.branch_at(at.branch).ok_or_else(|| {
        no_such(format!(
            "branch {} is not in the answer; the answer has {} branches",
            at.branch,
            count(answer)
        ))
    })?;
    render_step(&branch, at, topology, twin, query)
}

fn render_step(
    branch: &BranchView<'_>,
    at: StepRef,
    topology: &str,
    twin: &TwinJson,
    query: QueryJson,
) -> Result<StepOut, QueryError> {
    let step = branch.steps.get(at.step).ok_or_else(|| {
        QueryError::new(
            ErrorCode::NoSuchStep,
            format!(
                "step {} is not in branch {}; the branch has {} steps",
                at.step,
                at.branch,
                branch.steps.len()
            ),
        )
    })?;
    Ok(StepOut {
        rsim_json: VERSION,
        kind: "step".into(),
        topology: topology.to_string(),
        twin: twin.clone(),
        query,
        reply_of: at.reply_of,
        branch: at.branch,
        step: at.step,
        trace_step: crate::json::try_trace_step_json(at.step, step)?,
        source_lines: None,
    })
}

/// Atomic response construction. No caller receives the prefix of a failed
/// serialization. Bound capacity as well as length when growing the buffer.
#[derive(Debug)]
pub struct Buffer {
    bytes: Vec<u8>,
    limit: usize,
    pub exceeded: bool,
}

impl Buffer {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            exceeded: false,
        }
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl std::io::Write for Buffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > self.limit - self.bytes.len() {
            self.exceeded = true;
            return Err(std::io::Error::other("response exceeds byte limit"));
        }
        let needed = self.bytes.len() + data.len();
        if needed > self.bytes.capacity() {
            let capacity = needed
                .max(self.bytes.capacity().saturating_mul(2))
                .max(1024)
                .min(self.limit);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
