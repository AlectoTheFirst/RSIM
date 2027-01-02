/// <reference types="node" />
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import type { SetAnswer } from "../src/api/types";
import { keepTrace, TraceRequests } from "../src/page/query";
import { decisionParts, outcomeHeadline, packetScope } from "../src/ladder/setLayout";
import { buildGraph, exitId, pairKey, type TopologyOut } from "../src/topology/graph";
import { type MapPath, pathGraphInput, visiblePathMarks } from "../src/topology/paths";
import { layoutMap } from "../src/topology/layout";
import { openView } from "../src/topology/draw";

const read = <T>(path: string): T => JSON.parse(readFileSync(new URL("../../crates/" + path, import.meta.url), "utf8"));
const answer = read<SetAnswer>("rsim-cli/tests/golden/set-mini-enterprise.json").answer;
const base = answer.branches[1]!;
const member = base.packets.members[0]!;
const packet = (src: string[], dst: string[]) => ({
  ...member, original: { ...member.original, "source.ip": { in: src }, "destination.ip": { in: dst } },
});
const input = { members: [packet(["192.0.2.0/24"], ["198.51.100.0/30"])] };

it("keeps live results and in-flight reads across refreshes but isolates scenarios and pins", () => {
  const old = "snapshot-2026-01-01-000000";
  const next = "snapshot-2026-01-01-000100";
  expect(keepTrace(old, next, true)).toBe(true);
  expect(keepTrace(old, next, false)).toBe(false);
  expect(keepTrace(old + "~scenario", next, true)).toBe(false);
  const requests = new TraceRequests();
  const valid = requests.start(old);
  expect(requests.switchTo(next, true)).toBe(false);
  expect(valid()).toBe(true);
  expect(requests.switchTo(next)).toBe(true);
  expect(valid()).toBe(false);
});

it("groups source partitions by policy while preserving individual path indices", () => {
  const branches = [0, 128].map((n, index) => ({
    ...base, index, packets: { members: [packet(["192.0.2." + n + "/25"], ["198.51.100.1"])] },
  }));
  const a = { ...answer, input, branches, forwarding_groups: [] };
  const rows = decisionParts(a);
  expect(rows).toHaveLength(1);
  expect(rows[0]?.branches).toEqual([0, 1]);
  expect(rows[0]?.fields[0]?.[1]).toBe("192.0.2.0/24 to 198.51.100.1");
  expect(rows[0]?.packets?.members).toHaveLength(2);
  expect(decisionParts({ ...a, branches: [...branches, answer.branches[2]!] })).toHaveLength(2);
  expect(outcomeHeadline(answer)).toBe("Some packets delivered, others dropped");
});

it("compacts destination prefixes without combining correlated address pairs", () => {
  const src = ["192.0.2.0/24"];
  const query = { members: [packet(src, ["198.51.100.0/24"])] };
  const dst = ["198.51.100.0/32", ...[2, 4, 8, 16, 32, 64, 128].map((n) => "198.51.100." + n + "/" + (32 - Math.log2(n)))];
  expect(packetScope(query, { members: [packet(src, dst)] })).toBe("192.0.2.0/24 to 198.51.100.0/24 except 198.51.100.1");
  expect(packetScope(input, { members: [
    packet(["192.0.2.1"], ["198.51.100.1"]), packet(["192.0.2.2"], ["198.51.100.2"]),
  ] })).toBe("2 original packet sets");
});

it("retains physical hops and the dashed external boundary in overlay and fits the path", () => {
  const topology = read<TopologyOut>("rsim-api/tests/golden/leaf-spine.topology.json");
  const exit = { device: "spine1", port: "wan0", peer: null };
  const paths: MapPath[] = [{ index: 0, devices: ["leaf1", "spine1"], hops: [["leaf1", "spine1"]],
    source: null, destination: null, exit, outcome: "exit" }];
  const g = buildGraph({ topology, ...pathGraphInput(paths) });
  const marks = visiblePathMarks(g, paths, "overlay", new Map());
  const id = exitId(exit);
  expect(marks.cards).toEqual(new Set(["d:leaf1", "d:spine1", id]));
  const link = pairKey("physical", "d:spine1", id);
  expect(marks.pairs.has(link)).toBe(true);
  expect(g.pair.get(link)?.dashed).toBe(true);
  expect(marks.ends.get(id)).toBe("exit");
  expect(marks.pairs.has(pairKey("physical", "d:leaf1", "d:spine1"))).toBe(true);
  const layout = layoutMap(g, new Set(), "overlay");
  const view = openView(layout, [...marks.cards], 800, 600, true);
  for (const key of marks.cards) {
    const card = layout.card.get(key)!;
    expect(card.x).toBeGreaterThanOrEqual(view.x);
    expect(card.y).toBeGreaterThanOrEqual(view.y);
    expect((card.x + card.w - view.x) * view.zoom).toBeLessThanOrEqual(800);
    expect((card.y + card.h - view.y) * view.zoom).toBeLessThanOrEqual(600);
  }
});

it("keeps tunnel segments alongside the physical route only on overlay", () => {
  const topology = read<TopologyOut>("rsim-api/tests/golden/leaf-spine.topology.json");
  const paths: MapPath[] = [{ index: 0, devices: ["leaf1", "spine1", "leaf2"],
    hops: [["leaf1", "spine1"], ["spine1", "leaf2"]], source: null, destination: null, exit: null, outcome: "deliver" }];
  const g = buildGraph({ topology, ...pathGraphInput(paths) });
  const tunnel = pairKey("overlay", "d:leaf1", "d:leaf2");
  const overlay = new Map([[0, [tunnel]]]);
  const physical = visiblePathMarks(g, paths, "physical", overlay);
  expect(physical.pairs).toEqual(new Set([
    pairKey("physical", "d:leaf1", "d:spine1"), pairKey("physical", "d:spine1", "d:leaf2"),
  ]));
  expect(visiblePathMarks(g, paths, "overlay", overlay).pairs).toEqual(new Set([...physical.pairs, tunnel]));
  expect(visiblePathMarks(g, paths, "underlay", overlay).pairs.size).toBe(0);
});
