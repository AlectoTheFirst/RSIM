/// <reference types="node" />
// The paths of an answer: the card Paths on the stored answers with
// equal-cost paths, on a generated answer with 64 paths and on a flood of
// 500 copies, the outcomes with their counts, the filter and the path strip.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Answer, Branch, PacketSet, PathAnswer, TraceStep } from "../src/api/types";
import type { BranchChange } from "../src/whatif/model";
import { listing, partAnswer, partList, recentOutcome, resultRows } from "../src/ladder/setLayout";
import { ladder } from "../src/ladder/layout";
import { collapseFloodAnswer, deviceSite, forwardPaths, pathIndex, replyPaths, selectedPath, stripOf, tally, withKind } from "../src/ladder/paths";
import { type SummaryPart, collapseDiffBranches, replyDiffSummary, summarizeDiffParts } from "../src/ladder/traceDiff";

function golden(name: string): PathAnswer {
  const url = new URL(`../../crates/rsim-cli/tests/golden/${name}.json`, import.meta.url);
  return JSON.parse(readFileSync(url, "utf8")) as PathAnswer;
}

/** The steps of a branch moved to other devices: `rename` gives the new name of each device. */
function moved(steps: readonly TraceStep[], rename: (d: string) => string): TraceStep[] {
  return steps.map((s) => {
    const d = s.device ?? null;
    if (!d) return s;
    const n = rename(d);
    return { ...s, device: n, function: `${n}${s.function.slice(d.length)}` };
  });
}

/**
 * An answer with `n` equal-cost paths over the middle device of the first
 * path of the stored answer ecmp: path i goes over `spine-<i>`, and each
 * fourth path drops.
 */
function wide(n: number): Answer {
  const a = golden("ecmp").answer;
  const base = a.branches[0]!;
  const drop = a.branches[1]!;
  const branches: Branch[] = Array.from({ length: n }, (_, i) => {
    const spine = `spine-${String(i + 1).padStart(2, "0")}`;
    const b = i % 4 === 3 ? drop : base;
    return { ...b, index: i, steps: moved(b.steps, (d) => (d === "r2" || d === "r3" ? spine : d)) };
  });
  return { ...a, branches, replies: [], summary: [{ ...a.summary[0]!, result: { kind: "depends_on_path", verdict: null, verdict_kind: null } }] };
}

/** An answer whose one forward path floods to `n` ports of a switch, each copy a branch. */
function flood(n: number): Answer {
  const a = golden("ecmp").answer;
  const base = a.branches[0]!;
  const branches: Branch[] = Array.from({ length: n }, (_, i) => {
    const steps = base.steps.map((s, j) =>
      j === base.steps.length - 1 ? { ...s, flood_copy: { flood: "sw-01/flood", port: `port/${i + 1}`, index: i, count: n } } : s,
    );
    return { ...base, index: i, steps, verdict: { kind: "deliver", destination: { endpoint: `host-${i + 1}`, device: null }, reason: null } };
  });
  return { ...a, branches, replies: [] };
}

describe("the paths of ecmp", () => {
  const a = golden("ecmp").answer;
  const p = forwardPaths(a);

  it("has one path for each branch, numbered from 1, with its devices in path order and its outcome", () => {
    expect(p.map((x) => [x.number, x.devices, x.verdict.kind])).toEqual([
      ["1", ["r1", "r2", "r4"], "deliver"],
      ["2", ["r1", "r3"], "drop"],
    ]);
    expect(p[1]!.at?.step.device).toBe("r3");
  });

  it("counts each outcome that occurs, and a click on one filters the paths", () => {
    expect(tally(p.map((x) => x.verdict.kind))).toEqual([
      ["deliver", 1],
      ["drop", 1],
    ]);
    expect(withKind(p, "drop").map((x) => x.number)).toEqual(["2"]);
    expect(withKind(p, null)).toHaveLength(2);
  });

  it("selects path 1, and the first path that the filter keeps", () => {
    expect(selectedPath(p, null)).toEqual({ replyOf: null, branch: 0 });
    expect(selectedPath(withKind(p, "drop"), { replyOf: null, branch: 0 })).toEqual({ replyOf: null, branch: 1 });
    expect(selectedPath([], null)).toBeNull();
  });

  it("draws the lanes and the strip of the selected path", () => {
    expect(ladder(a, "function", p[1]!.ref).lanes.map((l) => l.name)).toEqual(["r1", "r3"]);
    const s = stripOf(a, p[1]!.ref)!;
    expect(s.nodes.map((x) => x.name)).toEqual(["10.1.0.10", "r1", "r3"]);
    expect(s.end).toBe("drop");
    expect(s.atEndpoint).toBe(false);
  });

  it("gives each device of the strip its site", () => {
    const s = stripOf(a, p[1]!.ref, (d) => (d === "r1" ? "site-a" : null))!;
    expect(s.nodes.filter((x) => x.kind === "device")).toEqual([
      { kind: "device", name: "r1", site: "site-a" },
      { kind: "device", name: "r3", site: null },
    ]);
  });
});

describe("the site of a device", () => {
  const sites = new Map([
    ["core-01", "site-a"],
    ["console-01", "site-b"],
  ]);
  const store = new Map([["ap-01", "console-01"]]);

  it("takes the inventory device of the same name, else of the store device", () => {
    expect(deviceSite("core-01", sites, store)).toBe("site-a");
    expect(deviceSite("ap-01", sites, store)).toBe("site-b");
    expect(deviceSite("ap-01", new Map(sites).set("ap-01", "site-c"), store)).toBe("site-c");
    expect(deviceSite("edge-01", sites, store)).toBeNull();
  });
});

describe("the paths of leaf-spine", () => {
  const a = golden("leaf-spine").answer;

  it("has a path over each spine and the reply paths of each forward path", () => {
    expect(forwardPaths(a).map((x) => x.devices)).toEqual([
      ["leaf1", "spine1", "leaf2"],
      ["leaf1", "spine2", "leaf2"],
    ]);
    expect(replyPaths(a, 1).map((x) => [x.number, x.ref])).toEqual([
      ["2.1", { replyOf: 1, branch: 0 }],
      ["2.2", { replyOf: 1, branch: 1 }],
    ]);
    expect(replyPaths(a)).toHaveLength(4);
  });

  it("starts the strip at the source endpoint and ends it at the destination endpoint, with their addresses", () => {
    const s = stripOf(a, { replyOf: null, branch: 0 })!;
    expect(s.nodes).toEqual([
      { kind: "endpoint", name: "host1", address: "10.1.0.10", end: false },
      { kind: "device", name: "leaf1", site: null },
      { kind: "device", name: "spine1", site: null },
      { kind: "device", name: "leaf2", site: null },
      { kind: "endpoint", name: "host2", address: "10.2.0.10", end: true },
    ]);
    const r = stripOf(a, { replyOf: 0, branch: 1 })!;
    expect(r.nodes.map((x) => x.name)).toEqual(["host2", "leaf2", "spine2", "leaf1", "host1"]);
  });
});

describe("an answer with 64 paths", () => {
  const a = wide(64);
  const p = forwardPaths(a);

  it("has 64 paths in the order of the answer, each with its own devices", () => {
    expect(p).toHaveLength(64);
    expect(p[63]!.number).toBe("64");
    expect(p[63]!.devices).toEqual(["r1", "spine-64"]);
    expect(p.map((x) => [x.number, x.devices])).toEqual(Array.from({ length: 64 }, (_, i) =>
      [String(i + 1), i % 4 === 3 ? ["r1", "spine-" + String(i + 1).padStart(2, "0")] : ["r1", "spine-" + String(i + 1).padStart(2, "0"), "r4"]]));
  });

  it("counts 48 paths that deliver and 16 that drop, and filters to the 16", () => {
    expect(tally(p.map((x) => x.verdict.kind))).toEqual([
      ["deliver", 48],
      ["drop", 16],
    ]);
    const drops = withKind(p, "drop");
    expect(drops.map((x) => x.number).slice(0, 2)).toEqual(["4", "8"]);
    expect(pathIndex(drops, { replyOf: null, branch: 7 })).toBe(1);
  });

  it("has the lanes of the selected path only", () => {
    expect(ladder(a, "function", p[40]!.ref).lanes.map((l) => l.name)).toEqual(["r1", "spine-41", "r4"]);
  });
});

describe("a flood of 500 copies", () => {
  const a = flood(500);
  const p = forwardPaths(a);

  it("has one row for each copy, with the endpoint of the copy", () => {
    expect(p).toHaveLength(500);
    expect(p.map((x) => x.verdict.destination?.endpoint)).toEqual(Array.from({ length: 500 }, (_, i) => "host-" + (i + 1)));
    const last = ladder(a, "function", p[499]!.ref).rows.at(-1)!;
    expect(last.path).toEqual({ replyOf: null, branch: 499 });
    expect(last.steps.at(-1)!.flood_copy).toEqual({ flood: "sw-01/flood", port: "port/500", index: 499, count: 500 });
    expect(tally(p.map((x) => x.verdict.kind))).toEqual([["deliver", 500]]);
    expect(a.branches[499]!.steps.at(-1)!.flood_copy).toEqual({ flood: "sw-01/flood", port: "port/500", index: 499, count: 500 });
  });
});

describe("collapsing L2 flood copies", () => {
  const baseAnswer = golden("ecmp").answer;
  const tplBranch = baseAnswer.branches[0]!;
  const tplStep = tplBranch.steps[0]!;

  function floodBranch(index: number, port: string, count: number, verdictKind: string, bystanderDevice?: string): Branch {
    const code = verdictKind === "unknown" ? "no_link" : verdictKind === "drop" ? "denied" : "delivered";
    const macStep: TraceStep = { ...tplStep, index: 0, device: "sw-01", function: "sw-01/mac", flood_copy: null };
    const floodStep: TraceStep = {
      ...tplStep,
      index: 1,
      device: "sw-01",
      function: "sw-01/flood",
      flood_copy: { flood: "sw-01/flood", port, index, count },
    };
    const tailStep: TraceStep = {
      ...tplStep,
      index: 2,
      kind: bystanderDevice ? "mac_lookup" : "port_egress",
      device: bystanderDevice ?? "sw-01",
      function: bystanderDevice ? `${bystanderDevice}/mac` : `sw-01/${port}/out`,
      flood_copy: null,
      outcome: { kind: verdictKind, next: null, destination: null },
      reason: { code, detail: bystanderDevice ? "wrong destination mac" : `no known host on ${port}` },
    };
    return {
      ...tplBranch,
      index,
      steps: [macStep, floodStep, tailStep],
      verdict: {
        kind: verdictKind,
        destination: verdictKind === "deliver" ? { endpoint: "dst-host", device: null } : null,
        reason: { code, detail: bystanderDevice ? "wrong destination mac" : `no known host on ${port}` },
      },
    };
  }

  it("keeps the original reason codes and all raw paths when a complete flood is expanded", () => {
    const copies = Array.from({length: 500}, (_, i) => {
      const b = floodBranch(i, `port/${i + 1}`, 500, "unknown");
      b.verdict.reason = { code: "no_link", detail: "no known host on port" };
      return b;
    });
    const raw = { ...baseAnswer, branches: copies, replies: [] };
    const grouped = collapseFloodAnswer(raw);
    expect(grouped.floodBranchCount).toBe(500);
    expect(grouped.hiddenCopies).toBe(499);
    expect(tally(forwardPaths(grouped.answer).map(p => p.verdict.kind))).toEqual([["unknown", 1]]);
    expect(tally(forwardPaths(raw).map(p => p.verdict.kind))).toEqual([["unknown", 500]]);
    expect(grouped.answer.branches[0]!.verdict.reason?.code).toBe("no_link");
    expect(grouped.answer.branches[0]!.steps.at(-1)!.reason.code).toBe("no_link");
    expect(raw.branches[499]!.steps[1]!.flood_copy?.port).toBe("port/500");
  });

  it("collapses dead-end unknown and bystander drop flood copies into one branch at the flood step", () => {
    const answer: Answer = {
      ...baseAnswer,
      branches: [
        floodBranch(0, "port/2", 4, "unknown"),
        floodBranch(1, "port/4", 4, "unknown"),
        floodBranch(2, "port/6", 4, "drop", "host-b"),
        floodBranch(3, "port/8", 4, "unknown"),
      ],
      replies: [],
    };
    const collapsed = collapseFloodAnswer(answer);
    expect(collapsed.hiddenCopies).toBe(3);
    expect(collapsed.floodBranchCount).toBe(4);
    expect(collapsed.answer.branches).toHaveLength(1);
    const only = collapsed.answer.branches[0]!;
    expect(only.verdict.kind).toBe("unknown");
    expect(only.steps).toHaveLength(2);
    expect(only.steps[1]!.function).toBe("sw-01/flood");
    expect(only.steps[1]!.reason).toEqual({ code: "no_link", detail: "flooded across 4 ports" });
    expect(forwardPaths(collapsed.answer)[0]!.devices).toEqual(["sw-01"]);
    expect(collapsed.floods.get(only.index)?.ports).toBe(4);
  });

  it("keeps a winning deliver copy and hides bystander drop copies", () => {
    const answer: Answer = {
      ...baseAnswer,
      branches: [
        floodBranch(0, "port/2", 3, "drop", "host-b"),
        floodBranch(1, "port/4", 3, "deliver", "sw-02"),
        floodBranch(2, "port/6", 3, "unknown"),
      ],
      replies: [],
    };
    const collapsed = collapseFloodAnswer(answer);
    expect(collapsed.hiddenCopies).toBe(2);
    expect(collapsed.answer.branches).toHaveLength(1);
    expect(collapsed.answer.branches[0]!.verdict.kind).toBe("deliver");
    expect(collapsed.answer.branches[0]!.index).toBe(1);
    expect(collapsed.answer.branches[0]!.steps).toHaveLength(3);
  });

  it("leaves answers without flood copies unchanged", () => {
    const collapsed = collapseFloodAnswer(baseAnswer);
    expect(collapsed.hiddenCopies).toBe(0);
    expect(collapsed.answer).toBe(baseAnswer);
  });

  it("skips 1-port pass-through floods, surfaces router hand-off drops, and hides bystander trunk drops", () => {
    const mkPkt = (srcIp: string): PacketSet => {
      const h = {
        ...tplStep.input.members[0]!.original,
        "source.ip": { known: srcIp },
      };
      return { members: [{ original: h, current: h }] };
    };
    const hostPkt = mkPkt("198.51.100.10");
    const commonPrefix: TraceStep[] = [
      { ...tplStep, index: 0, kind: "mac_lookup", device: "ap-01", function: "ap-01/mac", input: hostPkt, flood_copy: null },
      {
        ...tplStep,
        index: 1,
        kind: "flood",
        device: "ap-01",
        function: "ap-01/flood",
        input: hostPkt,
        flood_copy: { flood: "ap-01/flood", port: "port/1", index: 0, count: 1 },
      },
      { ...tplStep, index: 2, kind: "mac_lookup", device: "sw-01", function: "sw-01/mac", input: hostPkt, flood_copy: null },
    ];
    const mkBranch = (index: number, port: string, verdictKind: string, tail: Partial<TraceStep>): Branch => ({
      ...tplBranch,
      index,
      packets: hostPkt,
      steps: [
        ...commonPrefix,
        {
          ...tplStep,
          index: 3,
          kind: "flood",
          device: "sw-01",
          function: "sw-01/flood",
          input: hostPkt,
          flood_copy: { flood: "sw-01/flood", port, index, count: 4 },
        },
        {
          ...tplStep,
          index: 4,
          input: hostPkt,
          flood_copy: null,
          outcome: { kind: verdictKind, next: null, destination: null },
          ...tail,
        },
      ],
      verdict: {
        kind: verdictKind,
        destination: null,
        reason: tail.reason ?? { code: verdictKind, detail: "unknown" },
      },
    });
    const answer: Answer = {
      ...baseAnswer,
      input: hostPkt,
      branches: [
        mkBranch(0, "port/1", "unknown", { kind: "port_egress", device: "sw-01", function: "sw-01/port/1/out", reason: { code: "no_link", detail: "no known host or link on port port/1" } }),
        mkBranch(1, "port/2", "drop", { kind: "port_ingress", device: "hv-01", function: "hv-01/nic0/in", reason: { code: "denied", detail: "VLAN not on port nic0" } }),
        mkBranch(2, "port/3", "drop", { kind: "layer3_hand_off", device: "r2", function: "r2/handoff/eth0", reason: { code: "denied", detail: "destination MAC not a MAC of the router" } }),
        mkBranch(3, "port/4", "drop", { kind: "layer3_hand_off", device: "r1", function: "r1/handoff/eth0", reason: { code: "denied", detail: "no router interface for the VLAN" } }),
      ],
      replies: [],
    };
    const collapsed = collapseFloodAnswer(answer);
    expect(collapsed.hiddenCopies).toBe(3);
    expect(collapsed.answer.branches).toHaveLength(1);
    const only = collapsed.answer.branches[0]!;
    expect(only.steps.at(-1)!.function).toBe("sw-01/flood");
    expect(forwardPaths(collapsed.answer)[0]!.devices).toEqual(["ap-01", "sw-01"]);
    const detail = only.verdict.reason?.detail ?? "";
    expect(detail).toBe("flooded across 4 ports, r1 dropped (no router interface for the VLAN)");
    expect(only.steps.at(-1)!.reason.detail).toBe(detail);
    expect(detail).not.toContain("hv-01");
    expect(detail).not.toContain("r2");
    expect(collapsed.representativeOf.get(0)).toBe(0);
    expect(collapsed.representativeOf.get(3)).toBe(0);
  });

  it.each(["drop", "unknown"])("keeps a split flood with a %s on UDP 80 selectable", (kind) => {
    const member = (port: number, ip = "192.0.2.1") => {
      const h = { ...tplStep.input.members[0]!.original, "network.iana_number": { known: 17 }, "source.ip": { known: ip }, "destination.port": { known: port } };
      return { original: h, current: h };
    };
    const dns = member(53);
    const web = member(80);
    const input = { members: [dns, web] };
    const copy = (index: number, id: number, verdict: string, packets: PacketSet): Branch => {
      const b = floodBranch(id, `port/${id}`, 2, verdict);
      return { ...b, index, packets, steps: b.steps.map((s, i) => ({ ...s, input: i > 1 ? packets : input, output: i ? packets : input })) };
    };
    const branches = [copy(0, 0, "deliver", { members: [dns] }), copy(1, 0, kind, { members: [web] }), copy(2, 1, "drop", input)];
    const answer = { ...baseAnswer, mode: "set", input, branches, replies: [] };
    const collapsed = collapseFloodAnswer(answer);
    for (const a of [collapsed.answer, answer, collapseFloodAnswer(answer).answer]) {
      expect(partList(a).map((p) => p.kind)).toEqual(["deliver", kind, "drop"]);
      for (const p of partList(a)) expect(partAnswer(a, p.branch).branches).toEqual([branches[p.branch]]);
    }
    const identical = [copy(0, 0, "deliver", input), copy(1, 1, "drop", input)];
    expect(collapseFloodAnswer({ ...answer, branches: identical }).hiddenCopies).toBe(1);
    expect(collapseFloodAnswer({ ...answer, branches: identical, branches_cut: { listed: 2, total: 3 } }).hiddenCopies).toBe(0);
    const diagonal = { members: [dns, member(80, "192.0.2.2")] };
    const opposite = { members: [web, member(53, "192.0.2.2")] };
    const crossed = [copy(0, 0, "deliver", diagonal), copy(1, 1, "drop", opposite)];
    expect(collapseFloodAnswer({ ...answer, branches: crossed }).hiddenCopies).toBe(0);
  });

  it("keeps distinct hosts separate when collapsing flood copies in a set answer", () => {
    const mkPkt = (srcIp: string): PacketSet => {
      const h = {
        ...tplStep.input.members[0]!.original,
        "source.ip": { known: srcIp },
      };
      return { members: [{ original: h, current: h }] };
    };
    const mkHostFlood = (baseIdx: number, srcIp: string): Branch[] => {
      const pkt = mkPkt(srcIp);
      return [0, 1].map((i) => {
        const branch = floodBranch(i, "port/" + (i + 1), 2, "unknown");
        return { ...branch, index: baseIdx + i, packets: pkt, steps: branch.steps.map((s) => ({ ...s, input: pkt, output: pkt })) };
      });
    };
    const answer: Answer = {
      ...baseAnswer,
      mode: "set",
      input: { members: [...mkPkt("198.51.100.10").members, ...mkPkt("198.51.100.11").members] },
      branches: [...mkHostFlood(0, "198.51.100.10"), ...mkHostFlood(2, "198.51.100.11")],
      replies: [],
    };
    const collapsed = collapseFloodAnswer(answer);
    expect(collapsed.hiddenCopies).toBe(2);
    expect(collapsed.answer.branches).toHaveLength(2);
    expect(collapsed.answer.branches.map((b) => b.index)).toEqual([0, 2]);
    expect(collapsed.answer.branches.map((b) => b.packets)).toEqual([mkPkt("198.51.100.10"), mkPkt("198.51.100.11")]);
    expect(collapsed.representativeOf).toEqual(new Map([[0, 0], [1, 0], [2, 2], [3, 2]]));
  });

  it("summarizes diff parts compactly and collapses flood copies in branch diffs", () => {
    const mkPkt = (srcIps: string[]): PacketSet => ({
      members: srcIps.map((ip) => {
        const h = {
          ...tplStep.input.members[0]!.original,
          "source.ip": ip.includes("/") ? { in: [ip] } : { known: ip },
        };
        return { original: h, current: h };
      }),
    });
    const queryIn = mkPkt(["198.51.100.0/24"]);
    const removed: SummaryPart[] = [
      { packets: queryIn, result: { kind: "same", verdict: { kind: "exit", destination: null, reason: { code: "exit", detail: "r1 wan0" } }, verdict_kind: "exit" } },
    ];
    const added: SummaryPart[] = [
      {
        packets: {
          members: [
            {
              original: {
                ...tplStep.input.members[0]!.original,
                "source.ip": { in: ["198.51.100.1/32", "198.51.100.2/32", "198.51.100.3/32", "198.51.100.4/32"] },
              },
              current: {
                ...tplStep.input.members[0]!.original,
                "source.ip": { in: ["198.51.100.1/32", "198.51.100.2/32", "198.51.100.3/32", "198.51.100.4/32"] },
              },
            },
          ],
        },
        result: { kind: "same", verdict: { kind: "unknown", destination: null, reason: null }, verdict_kind: "unknown" },
      },
    ];
    const partRows = summarizeDiffParts(queryIn, removed, added);
    expect(partRows).toHaveLength(2);
    expect(partRows[0]!.shortPackets).toBe("all packets");
    expect(partRows[0]!.expandable).toBe(false);
    expect(partRows[1]!.shortPackets).toBe("source.ip (4 prefixes)");
    expect(partRows[1]!.expandable).toBe(true);
    expect(partRows[1]!.fullPackets).toContain("198.51.100.4/32");

    const answer: Answer = {
      ...baseAnswer,
      input: queryIn,
      branches: [
        floodBranch(0, "port/2", 3, "unknown"),
        floodBranch(1, "port/4", 3, "unknown"),
        floodBranch(2, "port/6", 3, "drop", "hv-01"),
      ],
      replies: [],
    };
    const collapsed = collapseFloodAnswer(answer);
    const diffBranches: BranchChange[] = answer.branches.map((b, i) => ({
      change: i === 0 ? "changed" : "added",
      branch: { index: b.index, verdict: b.verdict, packets: b.packets, delay: b.delay, step: b.steps[1]! },
      before: i === 0 ? { index: 0, verdict: { kind: "exit", destination: null, reason: null }, packets: b.packets, delay: b.delay, step: null } : null,
      first_step: i === 0 ? 1 : null,
      reply: null,
    }));
    const cd = collapseDiffBranches(diffBranches, answer, collapsed, false);
    expect(cd.rawCount).toBe(3);
    expect(cd.hiddenCopies).toBe(2);
    expect(cd.rows).toHaveLength(1);
    expect(cd.rows[0]!.change).toBe("changed");
    expect(cd.rows[0]!.beforeVerdict).toBe("exit");
    expect(cd.rows[0]!.afterVerdict).toBe("unknown");
    expect(cd.rows[0]!.detail).toContain("flooded across 3 ports");
  });

  it("shows skipped reply causes and changed ingress, including on later flood copies", () => {
    const cause = {
      before_ran: false,
      ran: false,
      before_not_run_reason: "no reply ingress",
      not_run_reason: "reply over the node budget 1",
      diff: null,
    };
    const ingress = {
      before_ran: true,
      ran: true,
      diff: { counts: { changed: 0, added: 0, removed: 0 }, added_parts: [], removed_parts: [], branches: [], ingress_changed: true },
    };
    expect(replyDiffSummary(null)).toBe("same");
    expect(replyDiffSummary({ before_ran: true, ran: false })).toBe("stopped running");
    expect(replyDiffSummary(cause)).toBe("before: no reply ingress, after: reply over the node budget 1");
    expect(replyDiffSummary(ingress)).toBe("ingress changed");
    const branches = [0, 1, 2].map((i) => floodBranch(i, `port/${i}`, 3, "drop"));
    const answer = { ...baseAnswer, branches, replies: [] };
    const changes = branches.map((b, i): BranchChange => {
      const branch = { index: b.index, verdict: b.verdict, packets: b.packets, delay: b.delay, step: null };
      return { change: "changed", branch, before: branch, first_step: null, reply: [null, cause, ingress][i]! };
    });
    const diff = collapseDiffBranches(changes, answer, collapseFloodAnswer(answer), false);
    expect(diff.rows).toHaveLength(1);
    expect(diff.rows[0]!.reply).toContain(replyDiffSummary(cause));
    expect(diff.rows[0]!.reply).toContain("ingress changed");
  });

  it("keeps a changed copy separate from the delivered copy", () => {
    const b = floodBranch(0, "port/2", 2, "unknown");
    const answer = { ...baseAnswer, branches: [b, floodBranch(1, "port/4", 2, "deliver")], replies: [] };
    const branch = { index: b.index, verdict: b.verdict, packets: b.packets, delay: b.delay, step: b.steps[1]! };
    const change: BranchChange = { change: "changed", branch, before: { ...branch, verdict: { kind: "drop", destination: null, reason: null } }, first_step: 1, reply: null };
    const rows = (c: BranchChange) => collapseDiffBranches([c], answer, collapseFloodAnswer(answer), false).rows;
    expect(rows(change)[0]).toMatchObject({ branchIndex: 0, beforeVerdict: "drop", afterVerdict: "unknown", reply: "same" });
    for (const kind of ["added", "removed"] as const) {
      expect(rows({ ...change, change: kind, before: null })[0]!.reply).toBe("unpaired");
    }
  });

  it("keeps the cause of a meaningful unknown flood copy when collapsing", () => {
    const base = floodBranch(0, "port/2", 3, "unknown");
    const stpStep: TraceStep = {
      ...base.steps[2]!,
      reason: { code: "unhandled_stanza", detail: "spanning tree state not known after link down" },
    };
    const stpBranch: Branch = {
      ...base,
      steps: [base.steps[0]!, base.steps[1]!, stpStep],
      verdict: {
        kind: "unknown",
        destination: null,
        reason: { code: "unhandled_stanza", detail: "spanning tree state not known after link down" },
      },
    };
    const answer: Answer = {
      ...baseAnswer,
      branches: [
        stpBranch,
        floodBranch(1, "port/4", 3, "drop", "host-b"),
        floodBranch(2, "port/6", 3, "drop", "host-c"),
      ],
      replies: [],
    };
    const collapsed = collapseFloodAnswer(answer);
    expect(collapsed.answer.branches).toHaveLength(1);
    const only = collapsed.answer.branches[0]!;
    expect(only.verdict.reason?.code).toBe("unhandled_stanza");
    expect(only.verdict.reason?.detail).toContain("spanning tree state not known after link down");
    expect(only.verdict.reason?.detail).toContain("flooded across 3 ports");
  });
});

describe("summary results", () => {
  it("finds the original selection uncertainty in forward and reply listings", () => {
    const base = golden("ecmp").answer;
    const reason = { code: "selection_not_collected", detail: "The candidates end differently" };
    const result = { kind: "same", verdict_kind: "unknown", verdict: { kind: "unknown", reason } };
    const summary = [{ packets: base.input, result }];
    const candidates = base.branches.map((b) => ({
      ...b, steps: b.steps.map((s) => s.alternative ? { ...s, alternative: { ...s.alternative, kind: "candidate" } } : s),
    }));
    for (const listed of [2, 1]) {
      const reply = { ...base, summary, branches: [], replies: [], branches_cut: { listed: 0, total: 2 } };
      const a = { ...base, mode: "set", summary, branches: candidates.slice(0, listed),
        branches_cut: listed === 1 ? { listed, total: 2 } : null,
        replies: [{ forward_branch: 0, ran: true, answer: reply }] };
      expect(resultRows(a, "unknown")[0]?.packets).toBe(base.input);
      expect(resultRows(a.replies[0]!.answer, "unknown")[0]?.verdict?.reason).toEqual(reason);
      expect(listing(a)).toBe(listed === 1 ? "1 of 2 listed" : "2");
      expect(listing(reply)).toBe("0 of 2 listed");
      expect(recentOutcome(a)).toBe("unknown selection_not_collected, reply unknown selection_not_collected");
      expect(forwardPaths(a)).toHaveLength(listed);
    }
    expect(resultRows(base)[0]?.kind).toBe("depends_on_path");
    expect(resultRows(golden("leaf-spine").answer)[0]?.kind).toBe("deliver");
  });

  it("keeps direct and WireGuard paths selectable at one external exit", () => {
    const base = golden("ecmp").answer;
    const template = base.branches[0]!;
    const step = template.steps[0]!;
    const verdict = { kind: "exit", reason: { code: "exited", detail: "edge wan" } };
    const branches = [[42, 45], [43, 44]].map((sources, index) => {
      const packets = { members: sources.flatMap((source) => [49152, 49153].map((port) => {
        const original = { ...base.input.members[0]!.original, "network.iana_number": { known: 6 }, "source.ip": { known: `192.0.2.${source}` }, "source.port": { known: port },
          "destination.ip": { known: "203.0.113.53" }, "destination.port": { known: 53 } };
        return { original, current: original };
      })) };
      const output = index ? { members: packets.members.map(({ original }) => ({ original, current: { ...original,
        "network.iana_number": { known: 17 }, "destination.ip": { known: "198.51.100.1" }, encap: [{ kind: "wireguard" }], inner: original } })) } : packets;
      return { ...template, index, verdict, packets: output, steps: [
        ...(index ? [{ ...step, function: "edge/wireguard/wg0", input: packets, output }] : []),
        { ...step, index, function: "edge/out/wan", input: output, output },
      ] };
    });
    const input = { members: branches.flatMap((b) => b.steps[0]!.input.members) };
    const answer = { ...base, mode: "set", branches, input, replies: [], summary: [{ packets: input, result: { kind: "same", verdict } }] };
    expect(resultRows(answer)).toHaveLength(1);
    expect(input.members).toHaveLength(8);
    const parts = partList(collapseFloodAnswer(answer).answer);
    expect(parts.map((p) => p.tunnel)).toEqual([null, expect.stringContaining("WireGuard")]);
    for (const p of parts) {
      const b = partAnswer(answer, p.branch).branches[0]!;
      expect(b.packets.members.map((m) => m.original)).toEqual(b.steps[0]!.input.members.map((m) => m.original));
      expect(b.packets.members[0]!.current["network.iana_number"]).toEqual({ known: p.branch ? 17 : 6 });
    }
  });
});

it("keeps the possible outcomes when only the delivering path is listed", () => {
  const base = golden("ecmp").answer;
  for (const other of ["drop", "unknown"]) {
    const result = { kind: "depends_on_path", verdict_kinds: ["deliver", other] };
    const a = { ...base, summary: [{ result, packets: base.input }], branches: base.branches.slice(0, 1),
      branches_cut: { listed: 1, total: 2 }, replies: [] };
    expect(resultRows(a)[0]?.kind).toBe("depends_on_path");
    expect(recentOutcome(a)).toContain(`deliver or ${other}`);
  }
});
