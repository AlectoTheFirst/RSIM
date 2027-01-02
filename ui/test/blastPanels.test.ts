/// <reference types="vite/client" />
import { type ComponentChildren, type VNode, h, render, isValidElement, toChildArray } from "preact";
import { act } from "preact/test-utils";
import { afterEach, expect, it, vi } from "vitest";
import triangle from "../../crates/rsim-cli/tests/golden/blast-radius-triangle.json?raw";
import { Card } from "../src/page/Card";
import { Segmented } from "../src/page/Segmented";
import { BlastReportView } from "../src/whatif/BlastPanels";
import type { BlastCause, BlastRadiusOut } from "../src/whatif/model";

const root = { childNodes: [] } as unknown as HTMLElement;
afterEach(() => act(() => render(null, root)));

// Render the report with its hooks. Expand the toolbar and the tab buttons
// so the same handlers and labels are exercised as on the page.
function content(children: ComponentChildren, nodes: VNode[]): string {
  return toChildArray(children).map(node => {
    if (!isValidElement(node)) return String(node);
    if (node.type === Card) return content(Card(node.props), nodes);
    if (node.type === Segmented) return content(Segmented(node.props as unknown as Parameters<typeof Segmented>[0]), nodes);
    nodes.push(node);
    return content(node.props.children, nodes);
  }).join("");
}

function panel() {
  let text = "";
  let nodes: VNode[] = [];
  const select = vi.fn();
  function Probe({ blast, selectedCause }: { blast: BlastRadiusOut; selectedCause: BlastCause | null }) {
    nodes = [];
    text = content(BlastReportView({
      blast, busy: false, error: null, hasScenario: true,
      selectedCause, selectedResult: null, selectedPath: null,
      onSelectCause: select, onSelectResult: vi.fn(), onSelectPath: vi.fn(),
    }), nodes);
    return null;
  }
  const filter = () => nodes.find(n => n.type === "input" && "aria-label" in n.props
    && n.props["aria-label"] === "Filter blast radius results")!.props as unknown as {
      value: string; onInput: (e: { currentTarget: { value: string } }) => void;
    };
  const button = (label: string) => nodes.find(n =>
    n.type === "button" && content(n.props.children, []).includes(label))?.props as
    { onClick: () => void; "aria-pressed"?: boolean } | undefined;
  return {
    show: (blast: BlastRadiusOut, selectedCause: BlastCause | null = null) =>
      act(() => render(h(Probe, { blast, selectedCause }), root)),
    search: (value: string) => act(() => filter().onInput({ currentTarget: { value } })),
    click: (label: string) => act(() => button(label)!.onClick()),
    rows: () => nodes.filter((n) => (n.type === "tr" && toChildArray(n.props.children).some((c) => isValidElement(c) && c.type === "td"))
      || (n.type === "button" && "class" in n.props && String(n.props.class).includes("whatif-cause-card")))
      .map((n) => content(n.props.children, [])),
    text: () => text, button, filter, select,
  };
}

it("keeps the return state visible when delivery starts and distinguishes a skipped comparison", async () => {
  const p = panel();
  const blast: BlastRadiusOut = JSON.parse(triangle);
  const denied = { before: "not delivered", after: "not delivered", regressions: [], regressions_total: 0 };
  for (const after of ["unknown", "symmetric"]) {
    await p.show({ ...blast, symmetry: { ...denied, after } });
    const state = `not delivered to ${after}`;
    expect(p.button(`symmetry (${state})`)).toBeDefined();
    await p.click("symmetry (0)");
    expect(p.text()).toContain(`symmetry ${state}, no regressions`);
    await p.click("summary (2)");
  }
  await p.show({ ...blast, symmetry: { ...denied, after: "unknown", incomplete: ["after symmetry"] }, incomplete: ["after symmetry"] });
  await p.click("symmetry (not delivered to unknown)");
  expect(p.text()).toContain("after symmetry");
  expect(p.text()).not.toContain("no regressions");
  await p.show({ ...blast, symmetry: denied });
  expect(p.button("symmetry (not applicable)")).toBeDefined();
});

it("clears a local filter while retaining totals and selected evidence", async () => {
  const p = panel();
  const blast: BlastRadiusOut = JSON.parse(triangle);
  const cause = blast.causes[0]!;
  const regression = { subject: "branch 1", detail: "return ACL deny 10", reason: "reply_fails", result: "refuted" as const, provenance: ["r2/config:10-10"] };
  blast.symmetry = { before: "symmetric", after: "reply fails", regressions: [regression], regressions_total: 1 };
  const original = JSON.stringify(blast);
  await p.show(blast);
  await p.click("rerouted");
  expect(p.select).toHaveBeenCalledWith(cause);
  await p.show(blast, cause);
  const checkTotals = () => {
    for (const label of ["summary (2)", "results (1)", "raw paths (2)", "symmetry (1)"]) {
      expect(p.button(label), label).toBeDefined();
    }
  };
  checkTotals();
  for (const [tab, evidence] of [
    ["summary (2)", "rerouted"], ["results (1)", "unknown"], ["raw paths (2)", "r3"], ["symmetry (1)", "return ACL deny 10"],
  ] as const) {
    await p.click(tab);
    const rows = p.rows();
    expect(rows.join(" "), tab).toContain(evidence);
    await p.search("unmatched phrase");
    expect(p.rows()).toEqual([]);
    checkTotals();
    expect(p.button(tab)?.["aria-pressed"]).toBe(true);
    expect(p.text()).toContain("No matching rows");
    expect(p.text()).not.toMatch(/no (forwarding causes changed|changed results|changed paths|regressions)/);
    await p.click("Clear filter");
    expect(p.filter().value).toBe("");
    expect(p.rows()).toEqual(rows);
    checkTotals();
  }
  expect(JSON.stringify(blast)).toBe(original);
  await p.search("unmatched phrase");
  await p.show({ ...blast, twin: { ...blast.twin, id: "another-twin" } });
  expect(p.filter().value).toBe("");
  expect(p.rows().join(" ")).toContain(regression.detail);
  checkTotals();
  expect(JSON.stringify(blast)).toBe(original);
});

it("separates unavailable, zero and row-limited cause counts in every panel", async () => {
  const p = panel();
  const blast: BlastRadiusOut = JSON.parse(triangle);
  const zero = { ...blast, causes: [], causes_total: 0 };
  for (const incomplete of [["forwarding causes"], ["forwarding causes", "8192 branches after", "before paths", "after paths"]]) {
    await p.show({ ...zero, incomplete });
    expect(p.button("Cause count unavailable")).toBeDefined();
    expect(p.button("summary (unavailable)")).toBeDefined();
    expect(p.text()).not.toMatch(/no forwarding causes changed|Forwarding causes \(0\)|0causes/);
    for (const reason of incomplete) expect(p.text()).toContain(reason);
    expect(p.button("results (1)")).toBeDefined();
  }
  await p.show({ ...zero, incomplete: ["before paths"], paths: { ...zero.paths, incomplete: ["before paths"] } });
  expect(p.button("summary (0)")).toBeDefined();
  expect(p.text()).toContain("no forwarding causes changed");
  const cut = {
    ...blast, causes: [], changed: [], paths: { ...blast.paths, paths: [] },
    symmetry: { before: "symmetric", after: "reply fails", regressions: [], regressions_total: 1 },
  };
  await p.show(cut);
  for (const tab of ["summary (2)", "results (1)", "raw paths (2)", "symmetry (1)"]) {
    await p.click(tab);
    expect(p.text()).toContain("Row limit");
    expect(p.text()).not.toMatch(/no (forwarding causes changed|changed results|changed paths|regressions)|No matching rows/);
  }
});
