//! A membership choice precedes every forwarding, replication and
//! reply decision. A path through one graph never enters another.
use super::*;
use crate::LinkAssignment;

pub(super) fn run(
    exec: &Executor<'_>,
    query: &Query,
    arenas: &mut Arenas,
    count: &mut Count,
) -> Result<Answer, ExecError> {
    let graphs = || std::iter::once(exec.twin).chain(exec.twin.alternatives());
    if let Some((d, i)) = &query.ingress
        && graphs().all(|t| t.ingress(d, i).is_none())
    {
        return Err(ExecError::UnknownIngress(d.clone(), i.clone()));
    }
    let arena = exec.arena(arenas, None);
    let mut groups: Vec<(Answer, Vec<&LinkAssignment>)> = Vec::new();
    for twin in graphs() {
        rsim_core::work::tick();
        let selection = twin
            .link_assignment()
            .expect("membership of a converged alternative");
        let evaluator = Executor {
            twin,
            opts: exec.opts,
            stop_replies: exec.stop_replies,
        };
        let mut answer = match evaluator.run_graph(query, arenas, count) {
            Err(ExecError::UnknownIngress(d, i)) => {
                let reason = Reason::new(
                    ReasonCode::NoSegment,
                    format!("{d}:{i} is not present in this topology"),
                );
                let run = ended(
                    &query.packets,
                    Ingress::NotFound(reason.clone()),
                    Verdict::Drop(reason),
                );
                assemble(query.mode, &query.packets, &arena, vec![run])?
            }
            result => result?,
        };
        // Compare complete DAGs in one arena. This retains copy counts,
        // owner indices, terminal state, guard evidence and return paths.
        normalize(&mut answer, &arena);
        check_arena(&arena)?;
        if let Some((_, same)) = groups.iter_mut().find(|(prior, _)| prior == &answer) {
            same.push(selection);
        } else {
            groups.push((answer, vec![selection]));
        }
    }
    if groups.len() == 1 {
        return Ok(groups.pop().unwrap().0);
    }
    let mut parts = Vec::new();
    let mut runs = Vec::new();
    let mut replies = Vec::new();
    let cause = &groups[0].1[0].reason;
    for (mut answer, assignments) in groups {
        annotate(&mut answer, &assignments);
        for mut reply in answer.replies {
            reply.run += runs.len();
            replies.push(reply);
        }
        runs.extend(answer.runs);
        parts.push(answer.summary);
    }
    let summary = crate::answer::topology_summary(parts, cause);
    let input = query.packets.copy_to(&arena);
    check_arena(&arena)?;
    Ok(Answer {
        mode: query.mode,
        input,
        runs,
        summary,
        replies,
    })
}

/// Visit each distinct return once, preserving shared replies.
fn returns(answer: &mut Answer, mut visit: impl FnMut(&mut Answer)) {
    let mut mapped = BTreeMap::new();
    for reply in &mut answer.replies {
        if let ReplyResult::Ran(a) = &mut reply.result {
            let from = Arc::as_ptr(a);
            let result = mapped.entry(from).or_insert_with(|| {
                let mut out = a.as_ref().clone();
                visit(&mut out);
                // Keep the original allocation alive for pointer identity.
                (Arc::clone(a), Arc::new(out))
            });
            *a = Arc::clone(&result.1);
        }
    }
}

fn normalize(a: &mut Answer, arena: &Arc<SetArena>) {
    let end = |e: &mut End| {
        if let Attr::Known(SessionMatch::New { entry } | SessionMatch::Untracked { entry }) =
            &mut Arc::make_mut(&mut e.ctx).session
        {
            *entry = entry.copy_to(arena);
        }
        e.state = Arc::new(e.state.copy_to(arena));
    };
    a.input = a.input.copy_to(arena);
    for part in &mut a.summary {
        part.packets = part.packets.copy_to(arena);
    }
    for run in &mut a.runs {
        run.input = run.input.copy_to(arena);
        match &mut run.body {
            RunBody::Ended(e) => end(e),
            RunBody::Walked(nodes) => {
                for edge in nodes.iter_mut().flat_map(|n| &mut n.edges) {
                    rsim_core::work::tick();
                    edge.step.input = edge.step.input.copy_to(arena);
                    edge.step.output = edge.step.output.copy_to(arena);
                    if let Some(e) = &mut edge.end {
                        end(e);
                    }
                }
            }
        }
    }
    returns(a, |b| normalize(b, arena));
}

fn annotate(a: &mut Answer, selections: &[&LinkAssignment]) {
    // When multiple physical assignments have identical complete answers,
    // only their common facts may be asserted as terminal state.
    let first = selections[0];
    let detail = selections
        .iter()
        .map(|s| s.description())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(" or ");
    let label = format!("{} ({detail})", first.reason);
    let end = |e: &mut End| {
        for fact @ (d, i, up) in &first.links {
            if selections.iter().all(|s| s.links.contains(fact)) {
                Arc::make_mut(&mut e.state).choose_link(d, i, *up);
            }
        }
    };
    for run in &mut a.runs {
        assume_reply_start(run, &label);
        match &mut run.body {
            RunBody::Ended(e) => end(e),
            RunBody::Walked(nodes) => {
                for (index, node) in nodes.iter_mut().enumerate() {
                    for edge in &mut node.edges {
                        rsim_core::work::tick();
                        if index == 0 {
                            for span in selections.iter().flat_map(|s| &s.spans) {
                                if !edge.step.provenance.contains(span) {
                                    edge.step.provenance.push(span.clone());
                                }
                            }
                        }
                        if let Some(e) = &mut edge.end {
                            end(e);
                        }
                    }
                }
            }
        }
    }
    returns(a, |b| annotate(b, selections));
}
