/// <reference types="vite/client" />
import { afterEach, expect, it, vi } from "vitest";
import { type ComponentChildren, isValidElement, toChildArray } from "preact";
import pathJson from "../../crates/rsim-cli/tests/golden/leaf-spine.json?raw";
import setJson from "../../crates/rsim-cli/tests/golden/set-mini-enterprise.json?raw";
import missedRoute from "../../crates/rsim-cli/tests/golden/leaf-spine-no-route.json?raw";
import routingJson from "../../crates/rsim-cli/tests/integration/routing_reasons.json?raw";
import { decidingStep, detailSources, ladder } from "../src/ladder/layout";
import { VerdictText } from "../src/ladder/Ladder";
import { StepPanel } from "../src/ladder/StepPanel";
import { unknownLabel } from "../src/ladder/setLayout";
import { expandTrace, type CompactTrace } from "../src/api/compact";
import { getQuery, traceComparison } from "../src/api/client";
import type { Answer, PathAnswer, SetAnswer, Span, Verdict } from "../src/api/types";

function compact(original: PathAnswer | SetAnswer): CompactTrace {
  const result = structuredClone(original);
  const trace: CompactTrace["trace"] = { packets: [], sources: [], steps: [], branches: [] };
  const todo: Answer[] = [result.answer];
  while (todo.length) {
    const current = todo.shift()!;
    for (const branch of current.branches) {
      trace.branches.push(branch.steps.map(step => trace.steps.push({
        ...step,
        input: trace.packets.push(step.input) - 1,
        output: trace.packets.push(step.output) - 1,
        provenance: step.provenance.map(span => trace.sources.push(span) - 1),
      }) - 1));
      branch.steps = [];
    }
    todo.unshift(...current.replies.flatMap(r => r.answer ? [r.answer] : []));
  }
  return { kind: "compact_trace", rsim_json: 2, result, trace };
}

const path = JSON.parse(pathJson) as PathAnswer;
const routingReasons: { reason: NonNullable<Verdict["reason"]>; provenance: Span[] }[] =
  JSON.parse(routingJson);
afterEach(() => vi.unstubAllGlobals());

it.each([["path", pathJson], ["set", setJson]])("restores every listed %s field, including reply evidence in order", (_, raw) => {
  const original = JSON.parse(raw!);
  expect(expandTrace(compact(original))).toStrictEqual(original);
});

it("shares repeated evidence across 512 paths without merging their identities", () => {
  const wire = compact(path);
  const answer = wire.result.answer;
  answer.replies = [];
  answer.branches = Array.from({ length: 512 }, (_, index) => ({ ...answer.branches[0]!, index }));
  wire.trace.branches = answer.branches.map(() => [...wire.trace.branches[0]!]);
  const { branches } = expandTrace(wire).answer;
  expect(branches.map(b => b.index)).toEqual(Array.from({ length: 512 }, (_, i) => i));
  expect(branches[511]!.steps).toStrictEqual(path.answer.branches[0]!.steps);
  expect(branches[511]!.steps[0]).toBe(branches[0]!.steps[0]);
});

it("rejects incomplete or misbound references before any branch is visible", () => {
  const wire = compact(path);
  const last = wire.trace.branches.pop()!;
  expect(() => expandTrace(wire)).toThrow("branch reference");
  wire.trace.branches.push(last);
  wire.trace.sources = [];
  expect(() => expandTrace(wire)).toThrow("source reference");
  const invalid = compact(path);
  invalid.trace.steps[0]!.output = -1;
  expect(() => expandTrace(invalid)).toThrow("output reference");
});

it("uses the supplied comparison once and rejects mismatched query and twin identities", async () => {
  const base = "snapshot-2026-12-30-010000";
  const twin = base + "~outage~abc";
  const qid = "qa";
  const wire = compact(path);
  wire.result.twin = { ...path.twin, id: twin, base };
  const comparison = { qid, twin: wire.result.twin, against: { ...path.twin, id: base }, diff: {} };
  const send = vi.fn().mockResolvedValueOnce(Response.json({ ...wire, comparison }))
    .mockResolvedValueOnce(Response.json({ ...comparison, qid: "other" }));
  vi.stubGlobal("fetch", send);
  const result = await getQuery(twin, qid, [], false, base);
  const trace = { ...result, qid, twin, down: [] };
  expect(await traceComparison(trace, base)).toEqual(comparison);
  expect(send.mock.calls).toHaveLength(1);
  expect(send.mock.calls[0]![0]).toContain("?form=full&compact=true&against=" + base);
  await expect(traceComparison({ ...trace, comparison: { ...result.comparison!, twin: path.twin } }, base))
    .rejects.toThrow("another query");
  expect(send.mock.calls[1]![0]).toContain("/diff?against=" + base);
});

it.each(["routing_budget", "routing_internal"])("preserves %s as the reported uncertainty", code => {
  const verdict = { ...path.answer.branches[0]!.verdict, kind: "unknown", reason: { code, detail: "routing unavailable" } };
  expect(unknownLabel(verdict)).toBe("routing unavailable");
  expect(unknownLabel({ ...verdict, reason: { code, detail: "" } })).toBe(code.replaceAll("_", " "));
});

function visibleText(children: ComponentChildren): string {
  return toChildArray(children).map(node => isValidElement(node)
    ? visibleText(node.props.children)
    : String(node)).join("");
}

it.each(routingReasons)("renders the forwarding cause $reason.detail with its evidence", ({ reason, provenance }) => {
  const file = JSON.parse(missedRoute) as PathAnswer;
  const failure = file.answer.branches[0]!;
  const last = failure.steps.at(-1)!;
  expect(last.function).toBe("spine1/route");
  failure.verdict = { kind: "unknown", destination: null, reason };
  last.outcome.kind = "unknown";
  last.reason = reason;
  last.provenance = provenance;
  file.answer.summary[0]!.result.verdict_kinds = ["deliver", "unknown"];
  const { answer } = expandTrace(compact(file));
  const branch = answer.branches[0]!;
  const verdict = VerdictText({ v: branch.verdict, at: decidingStep(branch) });
  expect(visibleText(verdict)).toContain(reason.detail);
  expect(unknownLabel(branch.verdict)).toBe(reason.detail);
  expect(answer.branches[1]!.verdict.kind).toBe("deliver");
  const row = ladder(answer, "function", { replyOf: null, branch: 0 }).rows.at(-1)!;
  expect(row.end).toBe("unknown");
  expect(detailSources(row.steps).map(entry => entry.span)).toEqual(provenance);
  const panel = StepPanel({
    row, actions: { copyExplain: vi.fn(), copyUrl: vi.fn() },
    onPrevious: null, onNext: null, onClose: vi.fn(), returnFocus: { current: null },
  });
  expect(visibleText(panel)).toContain(reason.detail);
  expect(visibleText(panel)).toContain("Reason code " + reason.code);
});

it("never substitutes another twin for the requested trace or its evidence", async () => {
  const { getSourceLines } = await import("../src/api/client");
  const send = vi.fn().mockResolvedValueOnce(Response.json(compact(path)))
    .mockResolvedValueOnce(Response.json({ source: { file: "r1" }, twin: path.twin }));
  vi.stubGlobal("fetch", send);
  await expect(getQuery("builtin.ecmp", "q")).rejects.toThrow("another snapshot");
  await expect(getSourceLines("builtin.ecmp", { file: "r1", first_line: 1, last_line: 2 })).rejects.toThrow("another snapshot");
  expect(send).toHaveBeenCalledTimes(2);
});

it("discards a late detail read when the user leaves that step", async () => {
  const { getSourceLines } = await import("../src/api/client");
  const controller = new AbortController();
  const send = vi.fn().mockResolvedValue(Response.json({ source: { file: "r1" }, twin: path.twin }));
  vi.stubGlobal("fetch", send);
  const request = getSourceLines(path.twin.id, { file: "r1", first_line: 1, last_line: 2 }, controller.signal);
  controller.abort();
  await expect(request).rejects.toMatchObject({ name: "AbortError" });
  expect(send.mock.calls[0]![1].signal).toBe(controller.signal);
});
