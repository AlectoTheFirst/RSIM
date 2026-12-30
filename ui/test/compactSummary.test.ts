/// <reference types="vite/client" />
import { expect, it, vi } from "vitest";
import pathJson from "../../crates/rsim-cli/tests/golden/leaf-spine.json?raw";
import { expandTrace, type CompactTrace } from "../src/api/compact";
import type { Branch, PathAnswer, TraceStep } from "../src/api/types";
import { collapseFloodAnswer, forwardPaths, replyPaths, stripOf } from "../src/ladder/paths";
import { ladderOf, ribNotChecked } from "../src/ladder/layout";

function fixture(count: number, flood: "none" | "complete" | "incomplete" | "different") {
  const result = JSON.parse(pathJson) as PathAnswer;
  const a = result.answer, first = a.branches[0]!, reply = a.replies[0]!, back = reply.answer!.branches[0]!;
  const trace: CompactTrace["trace"] = { packets: [], steps: [], branches: [], sources: [] };
  const id = (s: TraceStep) => trace.steps.push({
    ...s,
    input: trace.packets.push(s.input) - 1,
    output: trace.packets.push(s.output) - 1,
    provenance: s.provenance.map((span) => trace.sources.push(span) - 1),
  }) - 1;
  const ids = first.steps.map(id), replies = back.steps.map(id);
  const copies = Array.from({ length: count }, (_, index): Branch => {
    const path = [...ids];
    if (flood !== "none") {
      const step = first.steps[10]!;
      path[10] = id({ ...step, flood_copy: { index, count: count + Number(flood === "incomplete"), flood: "sw", port: String(index) } });
      // Equal prefixes with different dictionary IDs must still group.
      if (index === count - 1) {
        const s = first.steps[1]!;
        path[1] = id(flood === "different" ? { ...s, function: "another" } : s);
      }
    }
    trace.branches.push(path);
    const verdict = index % 2 && flood !== "none" ? { kind: "drop", destination: null, reason: { code: "no_link", detail: "No link" } } : first.verdict;
    return { ...first, index, steps: [], verdict };
  });
  a.branches = copies;
  a.replies = [reply];
  reply.answer!.branches = copies.map(({ index }) => {
    trace.branches.push([...replies]);
    return { ...back, index, steps: [] };
  });
  return expandTrace({ kind: "compact_trace", rsim_json: 2, result, trace }).answer;
}

it.each([32, 1024])("matches full geometry and evidence without collecting %i hidden branch arrays", (count) => {
  const a = fixture(count, "none");
  const reply = a.replies[0]!.answer!;
  const hidden = vi.spyOn(a.branches[1]!, "steps", "get");
  const hiddenReply = vi.spyOn(reply.branches[1]!, "steps", "get");
  expect(collapseFloodAnswer(a).hiddenCopies).toBe(0);
  expect(forwardPaths(a)).toHaveLength(count);
  expect(replyPaths(a, 0)).toHaveLength(count);
  const refs = [{ replyOf: null, branch: 0 }, { replyOf: 0, branch: count - 1 }];
  const first = ladderOf(a, "function", refs);
  const devices = ladderOf(a, "device", refs);
  const unchecked = ribNotChecked(a);
  expect(hidden).not.toHaveBeenCalled();
  expect(hiddenReply).not.toHaveBeenCalled();
  const full = { ...a, branches: [{ ...a.branches[0]! }], replies: [{ ...a.replies[0]!, answer: {
    ...reply, branches: [{ ...reply.branches.at(-1)! }],
  } }] };
  expect(first).toEqual(ladderOf(full, "function", refs));
  expect(devices).toEqual(ladderOf(full, "device", refs));
  expect(unchecked).toBe(ribNotChecked(full) * count);
  expect(stripOf(a, refs[1]!)).toEqual(stripOf(full, refs[1]!));
  expect(hidden).not.toHaveBeenCalled();
  expect(hiddenReply).not.toHaveBeenCalled();
});

it.each(["complete", "incomplete", "different"] as const)("retains distinct contexts in a %s flood", (kind) => {
  const a = fixture(32, kind);
  const hidden = vi.spyOn(a.branches[1]!, "steps", "get");
  const compact = collapseFloodAnswer(a);
  expect(hidden).not.toHaveBeenCalled();
  expect(compact.hiddenCopies).toBe(kind === "complete" ? 16 : 0);
  const full = collapseFloodAnswer({ ...a, branches: a.branches.map((b) => ({ ...b })) });
  expect(compact.representativeOf).toEqual(full.representativeOf);
  expect(compact.answer.branches.map((b) => b.index)).toEqual(full.answer.branches.map((b) => b.index));
});
