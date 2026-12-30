import type { Answer, PathAnswer, SetAnswer, TraceStep } from "./types";
import type { components } from "./schema";

export type CompactTrace = components["schemas"]["CompactTraceOut"];

function entry<T>(values: T[], index: number, name: string): T {
  const value = values[index];
  if (!Number.isSafeInteger(index) || value == null) throw new Error(`Invalid compact trace ${name} reference.`);
  return value;
}

/**
 * The dictionaries belong to this response alone. Check every reference before
 * publishing any branch. Expand each distinct step at most once, on first use.
 */
export function expandTrace(compact: CompactTrace): PathAnswer | SetAnswer {
  const { result, trace, drawing } = compact;
  const { packets, sources, steps, branches } = trace;
  if (compact.kind !== "compact_trace" || compact.rsim_json !== 2 || result.rsim_json !== compact.rsim_json ||
      (result.kind !== "path_answer" && result.kind !== "set_answer")) {
    throw new Error("Unrecognized compact trace.");
  }
  for (const step of steps) {
    entry(packets, step.input, "input");
    entry(packets, step.output, "output");
    for (const span of step.provenance) entry(sources, span, "source");
  }
  const expanded: TraceStep[] = [];
  function stepAt(id: number): TraceStep {
    const s = steps[id]!;
    return expanded[id] ??= {
      ...s, input: packets[s.input]!, output: packets[s.output]!, provenance: s.provenance.map(i => sources[i]!),
    };
  }
  let next = 0;
  function expand(answer: Answer): Answer {
    const forward = answer.branches.map(branch => {
      const ids = entry(branches, next++, "branch");
      if (branch.steps.length || !Array.isArray(ids)) throw new Error("Invalid compact trace branch.");
      for (const id of ids) entry(steps, id, "step");
      let path: TraceStep[] | undefined;
      return { ...branch, get steps() { return path ??= ids.map(stepAt); } };
    });
    const replies = answer.replies.map(r => r.answer ? { ...r, answer: expand(r.answer) } : r);
    return { ...answer, branches: forward, replies };
  }
  const answer = expand(result.answer);
  if (next !== branches.length) throw new Error("Unexpected compact trace branches.");
  if (drawing && drawing.twin.id !== result.twin.id) throw new Error("The path drawing belongs to another snapshot.");
  return drawing ? { ...result, answer, drawing } : { ...result, answer };
}
