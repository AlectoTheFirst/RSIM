import type { Answer, Branch, PathAnswer, SetAnswer, TraceStep } from "./types";
import type { components } from "./schema";

export type CompactTrace = components["schemas"]["CompactTraceOut"];

/** Positions in one validated branch. Device runs include each transition through an unnamed function. */
interface CompactPath {
  devices: (string | null)[];
  length: number;
  firstFlood: number;
  decision: number;
  tunnel: number;
  policy: number;
  unchecked: number;
  policySteps: number[] | undefined;
  at: (position: number) => TraceStep;
}

const paths = new WeakMap<Branch, CompactPath>();

export function compactPath(branch: Branch): CompactPath | undefined {
  return paths.get(branch);
}

/** Access a single dictionary entry without collecting all steps of its branch. */
export function branchStep(branch: Branch, position: number): TraceStep {
  const path = paths.get(branch);
  return path ? path.at(position) : branch.steps[position]!;
}

export function lastStep(branch: Branch): TraceStep | undefined {
  const path = paths.get(branch);
  return path ? (path.length ? path.at(path.length - 1) : undefined) : branch.steps.at(-1);
}

// A display width needs no packet expansion. Retain one number for the
// lifetime of the immutable answer, independent of the current font.
const longestName = new WeakMap<Answer, number>();
export function compactNameLength(answer: Answer): number | undefined {
  return longestName.get(answer);
}

export function functionLabel(st: Pick<TraceStep, "device" | "function">): string {
  const d = st.device;
  return d && st.function.startsWith(`${d}/`) ? st.function.slice(d.length + 1) : st.function;
}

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
  // Packet dictionaries can repeat across many paths. Measure each stack once.
  const depths: number[] = [];
  function stackDepth(id: number): number {
    return depths[id] ??= packets[id]!.members.reduce((n, m) => Math.max(n, m.current.encap?.length ?? 0), 0);
  }
  let next = 0;
  let longest = 0;
  const measured = new Uint8Array(steps.length);
  function expand(answer: Answer, depth = 0): Answer {
    const forward = answer.branches.map(branch => {
      const ids = entry(branches, next++, "branch");
      if (branch.steps.length || !Array.isArray(ids)) throw new Error("Invalid compact trace branch.");
      const devices: (string | null)[] = [];
      let policySteps: number[] | undefined;
      let firstFlood = -1, decision = -1, tunnel = -1, policy = -1, unchecked = 0;
      for (let i = 0; i < ids.length; ++i) {
        const id = ids[i]!;
        const step = entry(steps, id, "step");
        const device = step.device ?? null;
        if (devices.at(-1) !== device) devices.push(device);
        if (firstFlood < 0 && step.flood_copy && step.flood_copy.count > 1) firstFlood = i;
        if (step.outcome.kind !== "forward") decision = i;
        if (step.kind === "firewall_policy" || step.kind === "acl_match") policy = i;
        if (policy === i || step.kind === "source_nat" || step.kind === "destination_nat" || step.assumption) {
          (policySteps ??= []).push(i);
        }
        if (step.rib_guard === "not_checked") unchecked++;
        if (stackDepth(step.output) > stackDepth(step.input)) tunnel = i;
        if (depth <= 1 && !measured[id]) {
          measured[id] = 1;
          longest = Math.max(longest, functionLabel(step).length);
        }
      }
      let path: TraceStep[] | undefined;
      const result = { ...branch, get steps() { return path ??= ids.map(stepAt); } };
      paths.set(result, {
        devices, length: ids.length, firstFlood, decision: decision < 0 ? ids.length - 1 : decision,
        tunnel, policy, policySteps, unchecked, at: (i) => stepAt(ids[i]!),
      });
      return result;
    });
    const replies = answer.replies.map(r => r.answer ? { ...r, answer: expand(r.answer, depth + 1) } : r);
    return { ...answer, branches: forward, replies };
  }
  const answer = expand(result.answer);
  if (next !== branches.length) throw new Error("Unexpected compact trace branches.");
  if (drawing && drawing.twin.id !== result.twin.id) throw new Error("The path drawing belongs to another snapshot.");
  longestName.set(answer, longest);
  return drawing ? { ...result, answer, drawing } : { ...result, answer };
}
