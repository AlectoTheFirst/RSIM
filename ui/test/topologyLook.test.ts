/// <reference types="node" />
// The look of the layers of the map: the line of an underlay pair, the state
// of a pair, the quiet cards, the label at the middle of a line and the
// classes of a line and of a card.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MAP_COLOURS, mapColourProperty } from "../src/theme";
import { cardClass, countBox, labelBox, lineClass } from "../src/topology/draw";
import { LAYERS, type MapNode, type Pair, type TopoEdge, type TopologyOut, buildGraph, filterUnderlay, midLabel, pairState } from "../src/topology/graph";
import { type Line, layoutMap } from "../src/topology/layout";
import { quietCards } from "../src/topology/select";
import { fabric, site } from "./topologyEstates";

function underlay(a: string, b: string, facts: { sessions?: unknown[]; adjacencies?: unknown[] }): TopoEdge {
  return {
    id: `underlay:${a}|${b}`,
    layer: "underlay",
    from: a,
    to: b,
    facts: { sessions: facts.sessions ?? [], adjacencies: facts.adjacencies ?? [] },
    provenance: [],
    claims: {},
    branches: [],
    overlay: null,
  };
}

function session(a: string, b: string, families: string[], state: string) {
  return { vrf: "default", families, a: { device: a, address: "10.0.0.1", state: "Established" }, b: { device: b, address: "10.0.0.2", state: "Established" }, state, cause: "", pairing: "paired" };
}

function adjacency(a: string, b: string, sa: string, sb: string) {
  const side = (device: string, state: string) => ({ device, vrf: "default", process: "1", interface: "eth1", neighbor: "192.0.2.9", state });
  return { a: side(a, sa), b: side(b, sb), pairing: "paired" };
}

/** A fabric of 2 spines and 4 leaves. Each leaf has an underlay edge to `spine-01`, and `more` adds edges. */
function estate(more: TopoEdge[] = []): TopologyOut {
  const t = fabric(2, 4, 0).topology;
  return {
    ...t,
    layers: ["physical", "overlay", "underlay"],
    underlay: { protocols: ["bgp", "ospf"], families: ["ipv4-unicast", "ipv6-unicast"] },
    edges: [
      ...t.edges,
      underlay("leaf-001", "spine-01", { sessions: [session("leaf-001", "spine-01", ["ipv4-unicast"], "up"), session("leaf-001", "spine-01", ["ipv6-unicast"], "up")] }),
      underlay("leaf-002", "spine-01", { sessions: [session("leaf-002", "spine-01", ["ipv4-unicast"], "down")] }),
      underlay("leaf-003", "spine-01", { sessions: [session("leaf-003", "spine-01", ["ipv4-unicast"], "unknown")] }),
      underlay("leaf-004", "spine-01", { sessions: [session("leaf-004", "spine-01", ["ipv4-unicast"], "up")], adjacencies: [adjacency("leaf-004", "spine-01", "FULL/DR", "FULL/BDR")] }),
      ...more,
    ],
  };
}

const key = (layer: string, a: string, b: string) => `${layer}|d:${a}|d:${b}`;

describe("the line of an underlay pair", () => {
  const g = buildGraph({ topology: estate() });
  const phys = layoutMap(g, new Set(), "physical");
  const under = layoutMap(g, new Set(), "underlay");

  it("has the points, the ends and the middle of the physical line of the same 2 cards", () => {
    for (const leaf of ["leaf-001", "leaf-002", "leaf-003", "leaf-004"]) {
      const u = under.line.get(key("underlay", leaf, "spine-01"))!;
      const p = under.line.get(key("physical", leaf, "spine-01"))!;
      expect(u.layer).toBe("underlay");
      expect(u.pts).toEqual(p.pts);
      expect(u.ends).toEqual(p.ends);
      expect(u.mid).toEqual(p.mid);
    }
  });

  it("leaves each physical line at the points of the layer physical", () => {
    const lines = under.lines.filter((l) => l.layer === "physical");
    expect(lines).toHaveLength(8);
    for (const l of lines) expect(l.pts).toEqual(phys.line.get(l.key)!.pts);
  });

  it("has a route of its own between 2 cards with no physical line", () => {
    const far = buildGraph({ topology: estate([underlay("leaf-001", "leaf-002", { sessions: [session("leaf-001", "leaf-002", ["l2vpn-evpn"], "up")] })]) });
    const l = layoutMap(far, new Set(), "underlay");
    const own = l.line.get(key("underlay", "leaf-001", "leaf-002"))!;
    expect(own.pts.length).toBeGreaterThanOrEqual(4);
    expect(l.lines.filter((x) => x.layer === "physical").some((x) => JSON.stringify(x.pts) === JSON.stringify(own.pts))).toBe(false);
    expect(l.line.get(key("underlay", "leaf-003", "spine-01"))!.pts).toEqual(l.line.get(key("physical", "leaf-003", "spine-01"))!.pts);
  });
});

describe("the state of an underlay pair", () => {
  const g = buildGraph({ topology: estate() });
  const state = (leaf: string) => pairState(g.pair.get(key("underlay", leaf, "spine-01"))!);

  it("is up with each session and adjacency up, down with one down, else unknown with one of an unknown state", () => {
    expect(state("leaf-001")).toBe("up");
    expect(state("leaf-002")).toBe("down");
    expect(state("leaf-003")).toBe("unknown");
    expect(state("leaf-004")).toBe("up");
  });
});

describe("the quiet cards of a layer", () => {
  const g = buildGraph({ topology: site() });

  it("has no card in the layer physical", () => {
    expect(quietCards(g, "physical", new Set()).size).toBe(0);
  });

  it("has each card with no tunnel in the layer overlay", () => {
    expect([...quietCards(g, "overlay", new Set())].sort()).toEqual(["d:acc-02", "d:core-01", "d:core-02", "d:edge-01", "d:edge-02"]);
  });

  it("has no card with a mark of a path", () => {
    const q = quietCards(g, "overlay", new Set(["d:core-01"]));
    expect(q.has("d:core-01")).toBe(false);
    expect(q.has("d:core-02")).toBe(true);
  });

  it("has each card with no session or adjacency that the filter keeps in the layer underlay", () => {
    const u = buildGraph({ topology: estate() });
    expect([...quietCards(u, "underlay", new Set())].sort()).toEqual(["d:spine-02"]);
    const v6 = filterUnderlay(u, { protocols: new Set(["bgp"]), family: "ipv6-unicast" });
    expect([...quietCards(v6, "underlay", new Set())].sort()).toEqual(["d:leaf-002", "d:leaf-003", "d:leaf-004", "d:spine-02"]);
  });
});

describe("the label at the middle of a line", () => {
  const s = buildGraph({ topology: site() });
  const u = buildGraph({ topology: estate() });

  it("is the number of links of a physical pair with more than one link", () => {
    expect(midLabel(s.pair.get(key("physical", "core-01", "core-02"))!)).toBe("2");
    expect(midLabel(s.pair.get(key("physical", "core-01", "edge-01"))!)).toBeNull();
  });

  it("is the number of tunnels of an overlay pair with the word", () => {
    const p = s.pair.get(key("overlay", "acc-01", "acc-03"))!;
    expect(midLabel(p)).toBe("2 tunnels");
    expect(midLabel({ ...p, tunnels: p.tunnels.slice(0, 1) })).toBe("1 tunnel");
  });

  it("is the protocols of an underlay pair with the number of sessions and adjacencies", () => {
    expect(midLabel(u.pair.get(key("underlay", "leaf-001", "spine-01"))!)).toBe("BGP 2");
    expect(midLabel(u.pair.get(key("underlay", "leaf-004", "spine-01"))!)).toBe("BGP 1, OSPF 1");
  });

  it("has a box with its middle on the middle of the line, as the box of a number", () => {
    const line = { mid: { x: 300, y: 200, horizontal: true } } as unknown as Line;
    const b = labelBox(line, "BGP 2, OSPF 1");
    expect(b.x + b.w / 2).toBe(300);
    expect(b.y + b.h / 2).toBe(200);
    expect(labelBox(line, "12")).toEqual(countBox(line, 12));
  });
});

describe("the classes of a line", () => {
  const u = buildGraph({ topology: estate() });
  const off = { active: false, path: false, whatIfDown: false };
  const pair = (layer: string, leaf: string) => u.pair.get(key(layer, leaf, "spine-01"))!;

  it("has the layer of the pair", () => {
    expect(lineClass(pair("physical", "leaf-001"), off)).toBe("map-line layer-physical");
    const tunnel = buildGraph({ topology: site() }).pair.get(key("overlay", "acc-01", "acc-03"))!;
    expect(lineClass(tunnel, off)).toBe("map-line layer-overlay");
  });

  it("has the state of an underlay pair", () => {
    expect(lineClass(pair("underlay", "leaf-001"), off)).toBe("map-line layer-underlay state-up");
    expect(lineClass(pair("underlay", "leaf-002"), off)).toBe("map-line layer-underlay state-down");
    expect(lineClass(pair("underlay", "leaf-003"), { ...off, active: true })).toBe("map-line layer-underlay active state-unknown");
  });

  it("has `outside` for a physical pair that leaves the twin, and no `outside` for a tunnel", () => {
    const p: Pair = { ...pair("physical", "leaf-001"), dashed: true };
    expect(lineClass(p, off)).toBe("map-line layer-physical dashed outside");
    expect(lineClass({ ...p, layer: "overlay" }, off)).toBe("map-line layer-overlay dashed");
  });

  it("has the marks of the selection, of a path and of a What-If layer", () => {
    expect(lineClass(pair("physical", "leaf-001"), { active: true, path: true, whatIfDown: true })).toBe("map-line layer-physical active path whatif-down");
  });
});

describe("the classes of a card", () => {
  const node = (hatch: boolean): MapNode => ({ id: "d:a", kind: "device", label: "a", device: "a", count: null, functions: 1, hatch, edge: false, router: false });
  const off = { path: false, end: null, hover: false, quiet: false, whatIf: null };

  it("has `quiet` for a quiet card", () => {
    expect(cardClass(node(false), off)).toBe("map-card kind-device");
    expect(cardClass(node(false), { ...off, quiet: true })).toBe("map-card kind-device quiet");
  });

  it("has the marks of a path, of the pointer, of a card outside the twin and of a What-If layer", () => {
    expect(cardClass(node(true), { path: true, end: "deliver", hover: true, quiet: false, whatIf: "down" })).toBe(
      "map-card kind-device path end-deliver hover outside whatif-down",
    );
    expect(cardClass(node(false), { ...off, whatIf: "edited" })).toBe("map-card kind-device whatif-edited");
  });
});

describe("the CSS of the map", () => {
  const SRC = join(__dirname, "../src");
  const css = ["app.css", "topology/topology.css", "whatif/whatif.css"].map((f) => readFileSync(join(SRC, f), "utf8")).join("\n");
  const map = readFileSync(join(SRC, "topology/topology.css"), "utf8");

  it("has a line rule for each layer and for each state of an underlay pair", () => {
    expect(map).toContain(".map-line {");
    for (const l of LAYERS.filter((x) => x === "overlay")) expect(map).toContain(`.map-line.layer-${l} {`);
    expect(map).toContain(".map-line.layer-underlay.active {");
    for (const s of ["up", "down", "unknown"]) expect(map).toContain(`.map-line.state-${s} {`);
  });

  it("uses each map colour", () => {
    expect(MAP_COLOURS.filter((m) => !css.includes(`var(${mapColourProperty(m.id)})`) && !css.includes(`var(${mapColourProperty(m.id)}-tint)`)).map((m) => m.id)).toEqual([]);
  });

  it("takes each colour of the drawing from a map colour", () => {
    const a = map.indexOf("/* Tier bands */");
    const b = map.indexOf("/* The panel of a card */");
    const used = [...map.slice(a, b).matchAll(/(?:fill|stroke):\s*var\((--[a-z0-9-]+)\)/g)].map((m) => m[1]!);
    expect(used.length).toBeGreaterThan(0);
    expect(used.filter((v) => !v.startsWith("--map-colour-"))).toEqual([]);
  });

  it("has no CSS file with a map colour that the theme does not have", () => {
    const known = new Set(MAP_COLOURS.map((m) => mapColourProperty(m.id)));
    const files = readdirSync(SRC, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".css"));
    const used = files.flatMap((f) => [...readFileSync(join(SRC, f), "utf8").matchAll(/var\((--map-colour-[a-z0-9-]+?)(?:-tint)?\)/g)].map((m) => m[1]!));
    expect(used.filter((v) => !known.has(v))).toEqual([]);
  });
});
