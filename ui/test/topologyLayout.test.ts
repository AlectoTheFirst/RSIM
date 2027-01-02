/// <reference types="node" />
// The layout of the map on a small site, a fabric of 16 spines and 500
// leaves with 20,000 endpoints and a campus of 2,000 devices, and the window
// of the map.
import { checkCases } from "./cases";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SIZE, TYPE } from "../src/theme";
import { buildGraph, guestsOf, pairKey, type MapGraph, type TopologyOut } from "../src/topology/graph";
import { midOf, layoutMap, type Card, type MapLayout } from "../src/topology/layout";
import { pathGraphInput, pathsOf, type PathBriefOut } from "../src/topology/paths";
import { type Rect, centreOn, resizeView, ZOOM_MIN, cull, fitView, hitTest, indexLayout, panBy, showsText, toScreen, windowOf, zoomAt, zoomIn, zoomOut } from "../src/topology/view";
import { campus, fabric, overlay, physical, site } from "./topologyEstates";

const read = <T>(path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")) as T;

/**
 * The faults of a layout: overlapping cards, a segment that is not horizontal or vertical, a line that does not end at its cards, a segment through a card,
 * and with `shared` a part of a segment that 2 lines share.
 */
function faults(g: MapGraph, l: MapLayout, shared = true, layer?: "physical" | "overlay"): string[] {
  const out: string[] = [];
  const byRow = new Map<number, Card[]>();
  for (const c of l.cards) (byRow.get(c.row) ?? byRow.set(c.row, []).get(c.row)!).push(c);
  const rows = [...byRow.keys()].sort((a, b) => a - b);
  for (let i = 0; i < rows.length; i++) {
    const cs = byRow.get(rows[i]!)!;
    for (let j = 0; j < cs.length; j++) {
      for (let k = j + 1; k < cs.length; k++) {
        const a = cs[j]!;
        const b = cs[k]!;
        if (a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h) out.push(`overlap ${a.id} ${b.id}`);
      }
    }
    if (i > 0) {
      const top = Math.min(...cs.map((c) => c.y));
      const prevBottom = Math.max(...byRow.get(rows[i - 1]!)!.map((c) => c.y + c.h));
      if (top <= prevBottom) out.push(`row ${rows[i]} overlaps row ${rows[i - 1]}`);
    }
  }
  const onBorder = (c: Card, x: number, y: number) =>
    ((y === c.y || y === c.y + c.h) && x >= c.x && x <= c.x + c.w) || ((x === c.x || x === c.x + c.w) && y >= c.y && y <= c.y + c.h);
  const rowCards = rows.map((r) => {
    const cs = [...byRow.get(r)!].sort((a, b) => a.x - b.x);
    return { cs, top: Math.min(...cs.map((c) => c.y)), bottom: Math.max(...cs.map((c) => c.y + c.h)) };
  });
  const through = (x0: number, y0: number, x1: number, y1: number): Card | null => {
    const [xa, xb, ya, yb] = [Math.min(x0, x1), Math.max(x0, x1), Math.min(y0, y1), Math.max(y0, y1)];
    for (const r of rowCards) {
      if (r.bottom <= ya || r.top >= yb + (ya === yb ? 1 : 0)) continue;
      let lo = 0;
      let hi = r.cs.length;
      while (lo < hi) {
        const m = (lo + hi) >> 1;
        if (r.cs[m]!.x + r.cs[m]!.w <= xa) lo = m + 1;
        else hi = m;
      }
      for (let i = lo; i < r.cs.length && r.cs[i]!.x < xb + (xa === xb ? 1 : 0); i++) {
        const c = r.cs[i]!;
        if (xb > c.x && xa < c.x + c.w && yb > c.y && ya < c.y + c.h) return c;
      }
    }
    return null;
  };
  for (const line of l.lines) {
    const p = line.pts;
    if (p.length < 4) out.push(`short ${line.key}`);
    for (let i = 0; i < p.length; i += 2) {
      if (p[i]! < SIZE.cardGap || p[i]! > l.width - SIZE.cardGap || p[i + 1]! < 0 || p[i + 1]! > l.height) out.push(`outside ${line.key}`);
    }
    for (let i = 2; i < p.length; i += 2) {
      if (p[i] !== p[i - 2] && p[i + 1] !== p[i - 1]) out.push(`diagonal ${line.key}`);
    }
    const a = l.card.get(line.pair.a)!;
    const b = l.card.get(line.pair.b)!;
    if (!onBorder(a, p[0]!, p[1]!)) out.push(`start ${line.key}`);
    if (!onBorder(b, p[p.length - 2]!, p[p.length - 1]!)) out.push(`end ${line.key}`);
    for (let i = 2; i < p.length; i += 2) {
      const c = through(p[i - 2]!, p[i - 1]!, p[i]!, p[i + 1]!);
      if (c) out.push(`through ${c.id} ${line.key}`);
    }
  }
  const segs = new Map<string, { key: string; lo: number; hi: number }[]>();
  for (const line of l.lines) {
    const p = line.pts;
    for (let i = 2; i < p.length; i += 2) {
      const flat = p[i + 1] === p[i - 1];
      const k = flat ? `y${p[i + 1]}` : `x${p[i]}`;
      const [a, b] = flat ? [p[i - 2]!, p[i]!] : [p[i - 1]!, p[i + 1]!];
      (segs.get(k) ?? segs.set(k, []).get(k)!).push({ key: line.key, lo: Math.min(a, b), hi: Math.max(a, b) });
    }
  }
  for (const list of shared ? segs.values() : []) {
    for (let i = 0; i < list.length; i++) {
      for (let j = i + 1; j < list.length; j++) {
        const a = list[i]!;
        const b = list[j]!;
        if (a.key !== b.key && Math.min(a.hi, b.hi) > Math.max(a.lo, b.lo)) out.push(`shared ${a.key} ${b.key}`);
      }
    }
  }
  const pairCount = layer === "physical" ? g.pairs.filter((p) => p.layer === "physical").length : g.pairs.length;
  if (l.lines.length !== pairCount) out.push(`lines ${l.lines.length} pairs ${pairCount}`);
  return out;
}

describe("the layout of a site", () => {
  const g = buildGraph({
    topology: site(),
    endpoints: new Map([
      ["acc-01", 49],
      ["acc-02", 12],
    ]),
    outside: [{ device: "edge-01", port: "Te0/0/0/2", neighbour: "isp-a", remotePort: null }],
    pathEndpoints: [
      { label: "198.51.100.20", device: "acc-01", port: "Gi1/0/7" },
      { label: "198.51.100.21", device: "acc-01", port: "Gi1/0/8" },
    ],
  });
  const l = layoutMap(g);

  it("ranks the devices from the link graph with the devices of endpoints at the bottom", checkCases([
    ["ranks the devices from the link graph with the devices of endpoints at the bottom", () => {
      const rank = (id: string) => l.card.get(id)!.rank;
      expect([rank("o:isp-a"), rank("d:edge-01"), rank("d:core-01"), rank("d:acc-01"), rank("d:acc-02")]).toEqual([0, 1, 2, 3, 3]);
      expect(l.ranks).toBe(4);
    }],
    ["stacks the endpoint cards of a device below it, the endpoints card last", () => {
      const d = l.card.get("d:acc-01")!;
      const stack = ["e:acc-01:198.51.100.20", "e:acc-01:198.51.100.21", "g:acc-01"].map((id) => l.card.get(id)!);
      expect(stack.map((c) => [c.x, c.stack])).toEqual([
        [d.x, 0],
        [d.x, 1],
        [d.x, 2],
      ]);
      expect(stack[0]!.y).toBe(d.y + d.h + SIZE.mapRowGap);
      expect(stack[1]!.y).toBe(stack[0]!.y + SIZE.mapCardHeight + SIZE.mapStackGap);
    }],
    ["has no overlap, only horizontal and vertical segments, and each line from card to card", () => {
      expect(faults(g, l)).toEqual([]);
    }],
  ]));

  it("gives the same layout for the same input", () => {
    const again = layoutMap(buildGraph({ topology: site(), endpoints: new Map([["acc-01", 49], ["acc-02", 12]]), outside: [{ device: "edge-01", port: "Te0/0/0/2", neighbour: "isp-a", remotePort: null }], pathEndpoints: [{ label: "198.51.100.20", device: "acc-01", port: "Gi1/0/7" }, { label: "198.51.100.21", device: "acc-01", port: "Gi1/0/8" }] }));
    expect(JSON.stringify(again.cards.map((c) => [c.id, c.x, c.y]))).toBe(JSON.stringify(l.cards.map((c) => [c.id, c.x, c.y])));
    expect(JSON.stringify(again.lines.map((x) => [x.key, x.pts]))).toBe(JSON.stringify(l.lines.map((x) => [x.key, x.pts])));
  });

  it("puts the middle of a line at half its length", () => {
    const line = l.line.get(pairKey("physical", "d:core-01", "d:core-02"))!;
    expect(line.mid.horizontal || line.mid.x === line.pts[0]).toBe(true);
    expect(midOf([0, 0, 0, 40, 120, 40])).toEqual({ x: 40, y: 40, horizontal: true });
    expect(midOf([0, 0, 40, 0, 40, 120])).toEqual({ x: 40, y: 40, horizontal: false });
  });
});

describe("the layout of a site with a hypervisor", () => {
  const topology = site();
  topology.nodes.push({ id: "hv-01", kind: "device", label: "hv-01", device: "hv-01", functions: 10 });
  topology.edges.push(physical("acc-01", "hv-01", [["Gi1/0/9", "nic0", 1000]]));
  const g = buildGraph({
    topology,
    endpoints: new Map([
      ["acc-01", 49],
      ["acc-02", 12],
      ["hv-01", 41],
    ]),
  });
  const l = layoutMap(g, new Set(["hv-01"]));

  it("puts the hypervisor in the rank below its switch and all endpoints in one bottom band", checkCases([
    ["puts the hypervisor in the rank below its switch and all endpoints in one bottom band", () => {
      const rank = (id: string) => l.card.get(id)!.rank;
      expect([rank("d:core-01"), rank("d:acc-01"), rank("d:acc-02"), rank("d:hv-01")]).toEqual([1, 2, 2, 3]);
      expect(l.ranks).toBe(4);
      expect(l.card.get("d:hv-01")!.y).toBeGreaterThan(l.card.get("d:acc-01")!.y);
      expect(l.card.get("g:acc-01")!.y).toBe(l.card.get("g:hv-01")!.y);
      expect(l.card.get("g:acc-02")!.y).toBe(l.card.get("g:hv-01")!.y);
      expect(l.bands.filter((b) => b.label === "endpoints")).toHaveLength(1);
    }],
    ["puts the hypervisor in the column of its switch and avoids placing deferred endpoints under an idle switch", () => {
      expect(l.card.get("d:hv-01")!.x).toBe(l.card.get("d:acc-01")!.x);
      expect(l.card.get("g:hv-01")!.x).toBe(l.card.get("d:acc-01")!.x);
      expect(l.card.get("g:acc-02")!.x).toBe(l.card.get("d:acc-02")!.x);
      expect(l.card.get("g:acc-01")!.x).not.toBe(l.card.get("d:acc-03")!.x);
    }],
    ["connects the hypervisor directly from the bottom of its switch into the top of its card", () => {
      const hv = l.card.get("d:hv-01")!;
      const sw = l.card.get("d:acc-01")!;
      const line = l.lines.find((x) => (x.pair.a === "d:acc-01" && x.pair.b === "d:hv-01") || (x.pair.a === "d:hv-01" && x.pair.b === "d:acc-01"))!;
      const [end, start] = line.pair.a === "d:hv-01" ? line.ends : [line.ends[1], line.ends[0]];
      expect(end.side).toBe("top");
      expect(end.y).toBe(hv.y);
      expect(start.side).toBe("bottom");
      expect(start.y).toBe(sw.y + sw.h);
    }],
    ["puts the hypervisor in the rank of the other devices with endpoints with no hosts", () => {
      const flat = layoutMap(g);
      expect(flat.card.get("d:hv-01")!.rank).toBe(flat.card.get("d:acc-01")!.rank);
    }],
    ["has no overlap, only horizontal and vertical segments, and each line from card to card", () => {
      expect(faults(g, l)).toEqual([]);
    }],
  ]));
});

describe("the layout of a distribution switch with local endpoints and overlay peers", () => {
  const base = site();
  const topology: TopologyOut = {
    ...base,
    nodes: [
      { id: "core1", kind: "device", label: "core1", device: "core1", functions: 1 },
      { id: "swc-01", kind: "device", label: "swc-01", device: "swc-01", functions: 1 },
      { id: "ap-01", kind: "device", label: "ap-01", device: "ap-01", functions: 1 },
      { id: "ap-02", kind: "device", label: "ap-02", device: "ap-02", functions: 1 },
      { id: "vpn-peer", kind: "peer", label: "vpn-peer", device: null, functions: null },
    ],
    edges: [
      physical("core1", "swc-01", [["eth0", "25", 10_000]]),
      physical("swc-01", "ap-01", [["1", "1", 2500]]),
      physical("swc-01", "ap-02", [["2", "1", 2500]]),
      overlay("core1", "vpn-peer", 100),
    ],
  };
  const g = buildGraph({
    topology,
    endpoints: new Map([
      ["swc-01", 8],
      ["ap-01", 7],
      ["ap-02", 29],
    ]),
  });

  it("ranks the distribution switch above its leaf access points and hides overlay-only peers in physical mode", () => {
    const phys = layoutMap(g, new Set(), "physical");
    expect(phys.card.has("p:vpn-peer")).toBe(false);
    expect(phys.card.get("d:core1")!.rank).toBe(0);
    expect(phys.card.get("d:swc-01")!.rank).toBe(1);
    expect(phys.card.get("d:ap-01")!.rank).toBe(2);
    expect(phys.card.get("d:ap-02")!.rank).toBe(2);
    expect(phys.bands.map((b) => b.label)).toEqual(["edge", "core", "access", "endpoints"]);
    expect(phys.card.get("g:swc-01")!.row).toBe(phys.card.get("g:ap-01")!.row);

    const ov = layoutMap(g, new Set(), "overlay");
    expect(ov.card.has("p:vpn-peer")).toBe(true);
    expect(ov.bands.map((b) => b.label)).toEqual(["wan", "edge", "core", "access", "endpoints"]);
    expect(faults(g, phys, true, "physical")).toEqual([]);
    expect(faults(g, ov)).toEqual([]);
  });

  it("keeps straight vertical lines straight and multi-row routes inside the tier bands", () => {
    const wide: TopologyOut = {
      ...base,
      nodes: [
        { id: "core1", kind: "device", label: "core1", device: "core1", functions: 1, edge: true, router: true },
        { id: "swc-01", kind: "device", label: "swc-01", device: "swc-01", functions: 1 },
        { id: "ap-01", kind: "device", label: "ap-01", device: "ap-01", functions: 1 },
        { id: "ap-02", kind: "device", label: "ap-02", device: "ap-02", functions: 1 },
        { id: "swa-01", kind: "device", label: "swa-01", device: "swa-01", functions: 1 },
        { id: "swa-02", kind: "device", label: "swa-02", device: "swa-02", functions: 1 },
        { id: "ap-03", kind: "device", label: "ap-03", device: "ap-03", functions: 1 },
        { id: "pve-main", kind: "device", label: "pve-main/node/pve-main", device: "pve-main", functions: 1 },
      ],
      edges: [
        physical("core1", "swc-01", [["eth0", "25", 10_000]]),
        physical("swc-01", "ap-01", [["1", "1", 1000]]),
        physical("swc-01", "ap-02", [["2", "1", 1000]]),
        physical("swc-01", "swa-01", [["3", "1", 1000]]),
        physical("swc-01", "swa-02", [["4", "1", 1000]]),
        physical("swc-01", "ap-03", [["5", "1", 1000]]),
        physical("swc-01", "pve-main", [["6", "1", 10_000]]),
      ],
    };
    const wg = buildGraph({
      topology: wide,
      endpoints: new Map([
        ["swc-01", 7],
        ["ap-01", 8],
        ["ap-02", 28],
        ["swa-01", 1],
        ["swa-02", 1],
        ["ap-03", 15],
        ["pve-main", 15],
      ]),
    });
    const l = layoutMap(wg, new Set(["pve-main"]), "physical");
    expect(faults(wg, l)).toEqual([]);

    const coreLine = l.line.get(pairKey("physical", "d:core1", "d:swc-01"))!;
    expect(coreLine.pts.length).toBe(4);
    expect(coreLine.pts[0]).toBe(coreLine.pts[2]);

    const swaEnd = l.line.get(pairKey("physical", "d:swa-01", "g:swa-01"))!;
    expect(swaEnd.pts.length).toBe(4);
    expect(swaEnd.pts[0]).toBe(swaEnd.pts[2]);

    const pveCard = l.card.get("d:pve-main")!;
    const pveLine = l.line.get(pairKey("physical", "d:swc-01", "d:pve-main"))!;
    const xs = pveLine.pts.filter((_, idx) => idx % 2 === 0);
    expect(Math.max(...xs)).toBeLessThanOrEqual(pveCard.x + pveCard.w);
  });
});

describe("edge and access classification and single endpoints band", () => {
  const base = site();

  it("keeps an idle access switch in access and puts core endpoints in the single bottom endpoints band", () => {
    const topology: TopologyOut = {
      ...base,
      nodes: [
        { id: "core1", kind: "device", label: "core1", device: "core1", functions: 1, edge: true, router: true },
        { id: "swc-01", kind: "device", label: "swc-01", device: "swc-01", functions: 1 },
        { id: "ap-01", kind: "device", label: "ap-01", device: "ap-01", functions: 1 },
        { id: "ap-02", kind: "device", label: "ap-02", device: "ap-02", functions: 1 },
        { id: "ap-03", kind: "device", label: "ap-03", device: "ap-03", functions: 1 },
        { id: "swa-01", kind: "device", label: "swa-01", device: "swa-01", functions: 1 },
        { id: "swa-02", kind: "device", label: "swa-02", device: "swa-02", functions: 1 },
        { id: "hv-01", kind: "device", label: "hv-01", device: "hv-01", functions: 1 },
        { id: "peer:198.51.100.1", kind: "peer", label: "vpn-a", device: null, functions: null },
        { id: "peer:198.51.100.2", kind: "peer", label: "vpn-b", device: null, functions: null },
      ],
      edges: [
        physical("core1", "swc-01", [["eth0", "25", 10_000]]),
        physical("swc-01", "ap-01", [["1", "1", 1000]]),
        physical("swc-01", "ap-02", [["2", "1", 1000]]),
        physical("swc-01", "ap-03", [["3", "1", 1000]]),
        physical("swc-01", "swa-01", [["4", "1", 1000]]),
        physical("swc-01", "swa-02", [["5", "1", 1000]]),
        physical("swc-01", "hv-01", [["6", "1", 10_000]]),
        overlay("core1", "peer:198.51.100.1", 0),
        overlay("core1", "peer:198.51.100.2", 0),
      ],
    };
    const g = buildGraph({
      topology,
      endpoints: new Map([
        ["swc-01", 7],
        ["ap-01", 7],
        ["ap-02", 27],
        ["ap-03", 14],
        ["swa-01", 1],
        ["hv-01", 15],
      ]),
    });

    const phys = layoutMap(g, new Set(["hv-01"]), "physical");
    expect(phys.card.get("d:core1")!.rank).toBe(0);
    expect(phys.card.get("d:swc-01")!.rank).toBe(1);
    for (const id of ["d:ap-01", "d:ap-02", "d:ap-03", "d:swa-01", "d:swa-02", "d:hv-01"]) {
      expect(phys.card.get(id)!.rank).toBe(2);
    }
    expect(phys.bands.map((b) => b.label)).toEqual(["edge", "core", "access", "endpoints"]);
    expect(phys.card.get("g:swc-01")!.row).toBe(phys.card.get("g:ap-01")!.row);
    expect(phys.card.get("g:swc-01")!.x).not.toBe(phys.card.get("d:swa-02")!.x);
    expect(faults(g, phys, true, "physical")).toEqual([]);

    const ov = layoutMap(g, new Set(["hv-01"]), "overlay");
    expect(ov.card.get("d:core1")!.rank).toBe(1);
    expect(ov.card.get("d:swc-01")!.rank).toBe(2);
    expect(ov.card.get("d:swa-02")!.rank).toBe(3);
    expect(ov.bands.map((b) => b.label)).toEqual(["wan", "edge", "core", "access", "endpoints"]);
    expect(faults(g, ov)).toEqual([]);
  });

  it("distinguishes an edge router from an idle switch using edge, router, or overlay peer signals", checkCases([
    ["distinguishes an edge router from an idle switch using edge, router, or overlay peer signals", () => {
      const make = (coreNode: TopologyOut["nodes"][number], extraNodes: TopologyOut["nodes"] = [], extraEdges: TopologyOut["edges"] = []) =>
        buildGraph({
          topology: {
            ...base,
            nodes: [
              coreNode,
              { id: "swc-01", kind: "device", label: "swc-01", device: "swc-01", functions: 1 },
              { id: "ap-01", kind: "device", label: "ap-01", device: "ap-01", functions: 1 },
              { id: "swa-02", kind: "device", label: "swa-02", device: "swa-02", functions: 1 },
              ...extraNodes,
            ],
            edges: [
              physical("core1", "swc-01", [["eth0", "1", 1000]]),
              physical("swc-01", "ap-01", [["2", "1", 1000]]),
              physical("swc-01", "swa-02", [["3", "1", 1000]]),
              ...extraEdges,
            ],
          },
          endpoints: new Map([["ap-01", 5]]),
        });

      const byEdge = layoutMap(make({ id: "core1", kind: "device", label: "core1", device: "core1", functions: 1, edge: true }), new Set(), "physical");
      expect([byEdge.card.get("d:core1")!.rank, byEdge.card.get("d:swc-01")!.rank, byEdge.card.get("d:swa-02")!.rank]).toEqual([0, 1, 2]);

      const byRouter = layoutMap(make({ id: "core1", kind: "device", label: "core1", device: "core1", functions: 1, router: true }), new Set(), "physical");
      expect([byRouter.card.get("d:core1")!.rank, byRouter.card.get("d:swc-01")!.rank, byRouter.card.get("d:swa-02")!.rank]).toEqual([0, 1, 2]);

      const byPeer = layoutMap(
        make(
          { id: "core1", kind: "device", label: "core1", device: "core1", functions: 1 },
          [{ id: "peer:203.0.113.1", kind: "peer", label: "remote", device: null, functions: null }],
          [overlay("core1", "peer:203.0.113.1", 0)],
        ),
        new Set(),
        "physical",
      );
      expect([byPeer.card.get("d:core1")!.rank, byPeer.card.get("d:swc-01")!.rank, byPeer.card.get("d:swa-02")!.rank]).toEqual([0, 1, 2]);
    }],
    ["places an edge router above access switches even when no device has endpoints", () => {
      const g = buildGraph({
        topology: {
          ...base,
          nodes: [
            { id: "core1", kind: "device", label: "core1", device: "core1", functions: 1, edge: true, router: true },
            { id: "swc-01", kind: "device", label: "swc-01", device: "swc-01", functions: 1 },
            { id: "swa-01", kind: "device", label: "swa-01", device: "swa-01", functions: 1 },
            { id: "swa-02", kind: "device", label: "swa-02", device: "swa-02", functions: 1 },
          ],
          edges: [
            physical("core1", "swc-01", [["eth0", "1", 1000]]),
            physical("swc-01", "swa-01", [["2", "1", 1000]]),
            physical("swc-01", "swa-02", [["3", "1", 1000]]),
          ],
        },
      });
      const l = layoutMap(g, new Set(), "physical");
      expect([l.card.get("d:core1")!.rank, l.card.get("d:swc-01")!.rank, l.card.get("d:swa-01")!.rank, l.card.get("d:swa-02")!.rank]).toEqual([0, 1, 2, 2]);
      expect(l.bands.map((b) => b.label)).toEqual(["edge", "core", "access"]);
      expect(faults(g, l)).toEqual([]);
    }],
  ]));

  it("routes stacked trace and count endpoint cards of an upper-rank switch into the bottom endpoints band without faults", () => {
    const g = buildGraph({
      topology: {
        ...base,
        nodes: [
          { id: "core1", kind: "device", label: "core1", device: "core1", functions: 1, edge: true, router: true },
          { id: "swc-01", kind: "device", label: "swc-01", device: "swc-01", functions: 1 },
          { id: "ap-01", kind: "device", label: "ap-01", device: "ap-01", functions: 1 },
          { id: "swa-02", kind: "device", label: "swa-02", device: "swa-02", functions: 1 },
        ],
        edges: [
          physical("core1", "swc-01", [["eth0", "1", 1000]]),
          physical("swc-01", "ap-01", [["2", "1", 1000]]),
          physical("swc-01", "swa-02", [["3", "1", 1000]]),
        ],
      },
      endpoints: new Map([
        ["swc-01", 6],
        ["ap-01", 10],
      ]),
      pathEndpoints: [{ label: "198.51.100.10", device: "swc-01", port: "7" }],
    });
    const l = layoutMap(g, new Set(), "physical");
    expect(l.bands.map((b) => b.label)).toEqual(["edge", "core", "access", "endpoints"]);
    expect(l.card.get("e:swc-01:198.51.100.10")!.stack).toBe(0);
    expect(l.card.get("g:swc-01")!.stack).toBe(1);
    expect(l.card.get("e:swc-01:198.51.100.10")!.row).toBe(l.card.get("g:ap-01")!.row);
    expect(faults(g, l)).toEqual([]);
  });

  it("detours down the column gutter when a direct link skips over a card in the same column", () => {
    const g = buildGraph({
      topology: {
        ...base,
        nodes: [
          { id: "edge1", kind: "device", label: "edge1", device: "edge1", functions: 1, edge: true, router: true },
          { id: "core1", kind: "device", label: "core1", device: "core1", functions: 1, router: true },
          { id: "acc1", kind: "device", label: "acc1", device: "acc1", functions: 1 },
        ],
        edges: [
          physical("edge1", "core1", [["eth0", "eth0", 1000]]),
          physical("core1", "acc1", [["eth1", "eth0", 1000]]),
          overlay("edge1", "acc1", 50001),
        ],
      },
      endpoints: new Map([["acc1", 4]]),
    });
    const l = layoutMap(g);
    const edgeCard = l.card.get("d:edge1")!;
    const accCard = l.card.get("d:acc1")!;
    expect(edgeCard.col).toBe(accCard.col);
    expect(accCard.row).toBe(edgeCard.row + 2);
    const line = l.line.get(pairKey("overlay", "d:acc1", "d:edge1"))!;
    const middle = l.card.get("d:core1")!;
    const side = line.ends[0].side;
    expect(["left", "right"]).toContain(side);
    expect(line.ends[1].side).toBe(side);
    const xs = line.pts.filter((_, i) => i % 2 === 0);
    if (side === "left") expect(Math.min(...xs)).toBeLessThan(middle.x);
    else expect(Math.max(...xs)).toBeGreaterThan(middle.x + middle.w);
    expect(faults(g, l)).toEqual([]);
  });
});

describe("the layout of leaf-spine with the paths of its stored answer", () => {
  const topology = read<TopologyOut>("../../crates/rsim-api/tests/golden/leaf-spine.topology.json");
  const paths = pathsOf(read<PathBriefOut>("../../crates/rsim-cli/tests/golden/leaf-spine.steps.json"));
  const g = buildGraph({ topology, ...pathGraphInput(paths) });
  const l = layoutMap(g);

  it("puts the spines above the leaves and the endpoints below their leaves", () => {
    expect(l.cards.filter((c) => c.rank === 0).map((c) => c.id)).toEqual(["d:spine1", "d:spine2"]);
    expect(l.card.get("e:leaf2:host2")!.x).toBe(l.card.get("d:leaf2")!.x);
    expect(faults(g, l)).toEqual([]);
  });
});

describe("the layout of a fabric of 16 spines and 500 leaves with 20,000 endpoints", () => {
  const f = fabric(16, 500, 20000);
  const g = buildGraph({ topology: f.topology, endpoints: f.counts });
  const l = layoutMap(g);

  it("has the 16 spines in the top rank and the leaves in rows of 32 with their endpoints card below each", checkCases([
    ["has the 16 spines in the top rank and the leaves in rows of 32 with their endpoints card below each", () => {
      const top = l.cards.filter((c) => c.rank === 0);
      expect(top).toHaveLength(16);
      const leafRows = new Set(l.cards.filter((c) => c.node.kind === "device" && c.rank === 1).map((c) => c.row));
      expect(leafRows.size).toBe(16);
      const lengths = [...leafRows].map((row) => l.cards.filter((c) => c.row === row && c.rank === 1).length);
      expect(lengths.sort((a, b) => a - b)).toEqual([20, ...Array(15).fill(32)]);
      expect(top.map((c) => c.id).sort()).toEqual(Array.from({ length: 16 }, (_, i) => "d:spine-" + String(i + 1).padStart(2, "0")));
      const groups = l.cards.filter((c) => c.node.kind === "endpoints");
      expect(groups).toHaveLength(500);
      expect(groups.reduce((n, c) => n + (c.node.count ?? 0), 0)).toBe(20000);
      for (const [device, count] of f.counts) {
        const leaf = l.card.get("d:" + device)!;
        const group = l.card.get("g:" + device)!;
        expect(group.node, device).toMatchObject({ device, kind: "endpoints", count });
        expect(group.x, device).toBe(leaf.x);
        expect(group.y, device).toBeGreaterThanOrEqual(leaf.y + leaf.h);
      }
    }],
    ["has no overlap, only horizontal and vertical segments, and each line from card to card", () => {
      expect(l.lines.map((x) => x.key).sort()).toEqual(g.pairs.map((x) => x.key).sort());
      expect(faults(g, l, false)).toEqual([]);
    }],
    ["gives the same layout for the same input", () => {
      const fresh = fabric(16, 500, 20000);
      const again = layoutMap(buildGraph({ topology: fresh.topology, endpoints: fresh.counts }));
      expect(again.lines.map((x) => [x.key, x.pts])).toEqual(l.lines.map((x) => [x.key, x.pts]));
    }],
  ]));
});

// Full scan of orthogonal segments without the viewport index or its grid cutover.
function checkWindow(layout: MapLayout, r: Rect, layer: "physical" | "overlay" | "underlay") {
  const horizontal = (x: number) => x >= r.x && x <= r.x + r.w;
  const vertical = (y: number) => y >= r.y && y <= r.y + r.h;
  const cards = layout.cards.filter((c) => !(c.x > r.x + r.w || c.x + c.w < r.x || c.y > r.y + r.h || c.y + c.h < r.y));
  const lines = layout.lines.filter(({ layer: actual, pts }) => {
    if (actual !== layer) return false;
    for (let i = 2; i < pts.length; i += 2) {
      const x = pts[i]!, y = pts[i + 1]!, a = pts[i - 2]!, b = pts[i - 1]!;
      if (x === a && horizontal(x) && !(Math.min(b, y) > r.y + r.h || Math.max(b, y) < r.y)) return true;
      if (y === b && vertical(y) && !(Math.min(a, x) > r.x + r.w || Math.max(a, x) < r.x)) return true;
    }
    return false;
  });
  const result = cull(indexLayout(layout), r, layer);
  expect(result.cards.map((c) => c.id)).toEqual(cards.map((c) => c.id));
  expect(result.lines.map((l) => l.key)).toEqual(lines.map((l) => l.key));
  return result;
}

describe("the layout of a campus", () => {
  it("routes 4,000 links between 2,000 devices and clips the fit and zoomed windows", () => {
    const c = campus();
    const g = buildGraph({ topology: c.topology, endpoints: c.counts });
    expect(g.nodes.filter((n) => n.kind === "device")).toHaveLength(2000);
    const links = g.pairs.filter((p) => p.layer === "physical" && p.a.startsWith("d:") && p.b.startsWith("d:")).length;
    expect(links).toBe(4000);
    const l = layoutMap(g);
    const v = fitView(l, 1100, 700);
    checkWindow(l, windowOf(v, 1100, 700), "physical");
    checkWindow(l, windowOf(zoomAt(v, 8, 550, 350), 1100, 700), "physical");
    expect(l.lines.map((x) => x.key).sort()).toEqual(g.pairs.map((x) => x.key).sort());
    expect(faults(g, l, false)).toEqual([]);
  });
});

describe("the window of the map", () => {
  const g = buildGraph({ topology: site(), endpoints: new Map([["acc-01", 49]]) });
  const l = layoutMap(g);
  const ix = indexLayout(l);

  it("fits the map into the screen at most at zoom 1, centred", () => {
    const v = fitView(l, 4000, 4000);
    expect(v.zoom).toBe(1);
    expect(toScreen(v, l.width / 2, l.height / 2)).toEqual({ x: 2000, y: 2000 });
    const small = fitView(l, 400, 300);
    expect(small.zoom).toBeCloseTo(Math.min(400 / l.width, 300 / l.height));
  });

  it("keeps the map point under the pointer at a zoom, and moves the map with a drag", () => {
    const v = { x: 0, y: 0, zoom: 1 };
    const z = zoomAt(v, 2, 100, 50);
    expect(toScreen(z, 100, 50)).toEqual({ x: 100, y: 50 });
    expect(zoomOut(zoomIn(v, 800, 600), 800, 600).zoom).toBeCloseTo(1);
    expect(panBy(v, 30, -20)).toEqual({ x: -30, y: 20, zoom: 1 });
  });

  it("shows the text of a card only when its name is at least 9px high", () => {
    const least = SIZE.mapTextMin / TYPE.value.size;
    expect([showsText(1), showsText(least), showsText(least - 0.01)]).toEqual([true, true, false]);
  });

  it("culls the cards and lines outside the window", () => {
    const all = cull(ix, { x: 0, y: 0, w: l.width, h: l.height }, "physical");
    expect(all.cards).toHaveLength(l.cards.length);
    expect(all.lines).toHaveLength(l.lines.filter((x) => x.layer === "physical").length);
    const c = l.card.get("d:core-01")!;
    const one = cull(ix, { x: c.x + 10, y: c.y + 10, w: 20, h: 20 }, "physical");
    expect(one.cards.map((x) => x.id)).toEqual(["d:core-01"]);
    expect(one.lines).toEqual([]);
    expect(cull(ix, { x: 0, y: 0, w: l.width, h: l.height }, "overlay").lines.map((x) => x.key)).toEqual([pairKey("overlay", "d:acc-01", "d:acc-03")]);
  });

  it("hits a card under the pointer, else a line near it, else nothing", () => {
    const v = { x: 0, y: 0, zoom: 1 };
    const c = l.card.get("d:core-02")!;
    expect(hitTest(ix, v, c.x + 5, c.y + 5, "physical")).toMatchObject({ kind: "card", card: { id: "d:core-02" } });
    const line = l.line.get(pairKey("physical", "d:core-01", "d:acc-01"))!;
    const [x0, y0, x1, y1] = line.pts;
    const hit = hitTest(ix, v, (x0! + x1!) / 2 + 2, (y0! + y1!) / 2, "physical");
    expect(hit).toMatchObject({ kind: "line", line: { key: line.key } });
    const isolated = indexLayout({ ...l, cards: [], lines: [line] });
    expect(x0).toBe(x1);
    expect(hitTest(isolated, v, x0! + 7, (y0! + y1!) / 2, "physical")).toBeNull();
    expect(hitTest(ix, v, 1, 1, "physical")).toBeNull();
  });
});

it("returns the same cards and links in layout order for a wide window and its four quarters", () => {
  const t = site();
  t.edges.push({
    ...t.edges[0]!, id: "underlay:core-01|acc-03", layer: "underlay", from: "core-01", to: "acc-03",
    facts: { sessions: [{ a: { device: "core-01" }, b: { device: "acc-03" }, families: ["ipv4-unicast"], state: "up" }], adjacencies: [] },
  });
  const g = buildGraph({ topology: t, endpoints: new Map([["acc-01", 49]]) });
  for (const layer of ["physical", "overlay", "underlay"] as const) {
    const layout = layoutMap(g, new Set(), layer);
    const w = layout.width / 4;
    const h = layout.height / 4;
    const window = { x: w, y: h, w: 2 * w, h: 2 * h };
    const quarters = [w, 2 * w].flatMap((x) => [h, 2 * h].map((y) => checkWindow(layout, { x, y, w, h }, layer)));
    const cards = new Set(quarters.flatMap((q) => q.cards));
    const lines = new Set(quarters.flatMap((q) => q.lines));
    expect(lines.size, layer).toBeGreaterThan(0);
    expect(checkWindow(layout, window, layer)).toEqual({
      cards: layout.cards.filter((card) => cards.has(card)),
      lines: layout.lines.filter((line) => lines.has(line)),
    });
  }
});

describe("guest stack overview", () => {
  for (const count of [300, 2000]) {
    it(`fits every card of a ${count}-guest host and limits offscreen links`, () => {
      const pathEndpoints = guestsOf(["device", "endpoint", "port"],
        Array.from({ length: count }, (_, i) => ["leaf-001", "vm" + i, "tap" + i]));
      const layout = layoutMap(buildGraph({ topology: fabric(1, 1, 0).topology, pathEndpoints }));
      const ix = indexLayout(layout);
      expect(ix.attachments.size).toBe(count);
      for (const [w, h] of [[1100, 700], [420, 1160]] as const) {
        const fit = fitView(layout, w, h);
        expect(fit.zoom < ZOOM_MIN).toBe(count === 2000);
        const all = cull(ix, windowOf(fit, w, h), "physical", new Set());
        expect(all.cards.length).toBe(count + 2);
        expect(all.lines.length).toBe(count + 1);
        expect(all.cards.filter((c) => c.node.kind === "device")).toHaveLength(2);
        expect(resizeView(fit, layout, { w, h }, h, w)).toEqual(fitView(layout, h, w));
        const step = zoomIn(fit, w, h);
        expect(step.zoom / fit.zoom).toBeCloseTo(1.25);
        expect(zoomOut(step, w, h).zoom).toBeCloseTo(fit.zoom, 10);
        const panned = panBy(fit, 20, -40);
        expect(zoomIn(panned, w, h).zoom).toBe(step.zoom);
        for (const card of [layout.card.get("d:leaf-001")!, all.cards[0]!, all.cards.at(-1)!]) {
          const focus = centreOn(zoomAt(fit, 1 / fit.zoom, w / 2, h / 2), card, w, h);
          expect(hitTest(ix, focus, w / 2, h / 2, "physical")).toEqual({ kind: "card", card });
          const local = cull(ix, windowOf(focus, w, h), "physical", new Set());
          expect(local.lines.length).toBeLessThanOrEqual(local.cards.length + 1);
          const resized = resizeView(focus, layout, { w, h }, h, w);
          expect(hitTest(ix, resized, h / 2, w / 2, "physical")).toEqual({ kind: "card", card });
        }
        const rect = { x: 0, y: 0, w: layout.width, h };
        const marked = new Set(layout.lines.map((l) => l.key));
        expect(cull(ix, rect, "physical", marked)).toEqual(cull(ix, rect, "physical"));
        const local = new Set(cull(ix, rect, "physical", new Set()).lines.map((l) => l.key));
        const crossing = cull(ix, rect, "physical").lines.filter((l) => !local.has(l.key));
        expect(crossing.length).toBeGreaterThan(1);
        const mark = crossing[0]!.key;
        const selected = cull(ix, rect, "physical", new Set([mark]));
        expect(new Set(selected.lines.map((l) => l.key))).toEqual(new Set([...local, mark]));
      }
    });
  }
});
