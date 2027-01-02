import { describe, expect, it, vi } from "vitest";
import { panelSessions } from "../src/topology/draw";
import { type TopoEdge, type TopologyOut, buildGraph, filterUnderlay, pairState, underlayMark } from "../src/topology/graph";
import { layoutMap } from "../src/topology/layout";
import { type MapPath, pathMarks } from "../src/topology/paths";
import { MAP_LAYERS, resolveScope, routingLayers, scopeApi, type ScopeApi } from "../src/topology/scope";
import { sameCards } from "../src/topology/view";
import { fabric } from "./topologyEstates";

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
  return {
    vrf: "default",
    families,
    a: { device: a, address: "10.0.0.1", state: state === "up" ? "Established" : "Idle" },
    b: { device: b, address: "10.0.0.2", state: "unknown" },
    state,
    cause: "",
    pairing: "paired",
  };
}

function adjacency(a: string, b: string, sa: string, sb: string) {
  const side = (device: string, state: string, iface: string) => ({ device, vrf: "default", process: "1", interface: iface, neighbor: "192.0.2.9", state });
  return { a: side(a, sa, "eth1"), b: side(b, sb, "eth2"), pairing: "paired" };
}

/** A fabric of 2 spines and 4 leaves with an underlay edge for each leaf. */
function withUnderlay(): TopologyOut {
  const t = fabric(2, 4, 0).topology;
  return {
    ...t,
    layers: ["physical", "overlay", "underlay"],
    underlay: { protocols: ["bgp", "ospf"], families: ["ipv4-unicast", "ipv6-unicast"] },
    edges: [
      ...t.edges,
      underlay("leaf-001", "spine-01", { sessions: [session("leaf-001", "spine-01", ["ipv4-unicast"], "up"), session("leaf-001", "spine-01", ["ipv6-unicast"], "up")] }),
      underlay("leaf-002", "spine-01", { sessions: [session("leaf-002", "spine-01", ["ipv4-unicast"], "down")] }),
      underlay("leaf-003", "spine-01", { adjacencies: [adjacency("leaf-003", "spine-01", "FULL/DR", "INIT")] }),
      underlay("leaf-004", "spine-02", { adjacencies: [adjacency("leaf-004", "spine-02", "FULL/BDR", "unknown")] }),
    ],
  };
}

const key = (a: string, b: string) => `underlay|d:${a}|d:${b}`;

describe("the layer underlay of the map", () => {
  const g = buildGraph({ topology: withUnderlay() });

  it("reads the BGP sessions and the OSPF adjacencies of each device pair", () => {
    const p = g.pair.get(key("leaf-001", "spine-01"))!;
    expect(p.sessions.map((s) => [s.families, s.a.device, s.a.address, s.state])).toEqual([
      [["ipv4-unicast"], "leaf-001", "10.0.0.1", "up"],
      [["ipv6-unicast"], "leaf-001", "10.0.0.1", "up"],
    ]);
    const j = g.pair.get(key("leaf-003", "spine-01"))!.adjacencies;
    expect(j.map((x) => [x.a.device, x.a.interface, x.b.state])).toEqual([["leaf-003", "eth1", "INIT"]]);
  });

  it("marks a pair with a session or an adjacency that is down, else one that is not known", () => {
    expect(underlayMark(g.pair.get(key("leaf-001", "spine-01"))!)).toBeNull();
    expect(underlayMark(g.pair.get(key("leaf-002", "spine-01"))!)).toEqual({ state: "down", words: ["down"] });
    expect(underlayMark(g.pair.get(key("leaf-003", "spine-01"))!)).toEqual({ state: "down", words: ["INIT"] });
    expect(underlayMark(g.pair.get(key("leaf-004", "spine-02"))!)).toEqual({ state: "unknown" });
  });

  it("treats paired 2WAY/DROTHER peers as up and 2WAY/DR as down", () => {
    const t = fabric(2, 2, 0).topology;
    const withDrother = buildGraph({
      topology: {
        ...t,
        layers: ["physical", "underlay"],
        underlay: { protocols: ["ospf"], families: [] },
        edges: [
          ...t.edges,
          underlay("leaf-001", "spine-01", { adjacencies: [adjacency("leaf-001", "spine-01", "2WAY/DROTHER", "2WAY/DROTHER")] }),
          underlay("leaf-002", "spine-01", { adjacencies: [adjacency("leaf-002", "spine-01", "2WAY/DR", "2WAY/DROTHER")] }),
        ],
      },
    });
    expect(underlayMark(withDrother.pair.get(key("leaf-001", "spine-01"))!)).toBeNull();
    expect(underlayMark(withDrother.pair.get(key("leaf-002", "spine-01"))!)).toEqual({ state: "down", words: ["2WAY/DR"] });
  });

  it.each([
    ["FULL/DR", "2WAY/DROTHER", "down"],
    ["2WAY/DROTHER", "FULL/BDR", "down"],
    ["FULL/DR", "FULL/BDR", "up"],
    ["2WAY/DROTHER", "2WAY/DROTHER", "up"],
    ["INIT", "unknown", "down"],
    ["FULL/DR", "unknown", "unknown"],
  ])("keeps the OSPF pair %s and %s visible beside a healthy BGP session", (left, right, state) => {
    const t = fabric(1, 1, 0).topology;
    const a = "leaf-001";
    const b = "spine-01";
    const edge = underlay(a, b, {
      sessions: [session(a, b, ["ipv4-unicast"], "up")],
      adjacencies: [adjacency(a, b, left, right)],
    });
    const map = buildGraph({ topology: { ...t, layers: ["physical", "underlay"], edges: [...t.edges, edge] } });
    const pair = map.pair.get(key(a, b))!;
    expect(pairState(pair)).toBe(state);
    const row = panelSessions(map, "d:" + a).find((s) => s.protocol === "OSPF")!;
    expect(row.state).toBe(state);
    if (state === "down" && left !== "INIT") {
      expect(underlayMark(pair)).toEqual({ state, words: expect.arrayContaining([left, right]) });
      expect(row.words).toContain(left);
      expect(row.words).toContain(right);
    }
  });

  it("keeps the sessions and adjacencies of the chosen protocols and family", () => {
    const v6 = filterUnderlay(g, { protocols: new Set(["bgp", "ospf"]), family: "ipv6-unicast" });
    expect(v6.pair.get(key("leaf-001", "spine-01"))!.sessions.map((s) => s.families)).toEqual([["ipv6-unicast"]]);
    expect(v6.pair.has(key("leaf-002", "spine-01"))).toBe(false);
    expect(v6.pair.has(key("leaf-003", "spine-01"))).toBe(true);
    const ospf = filterUnderlay(g, { protocols: new Set(["ospf"]), family: null });
    expect(ospf.pairs.filter((p) => p.layer === "underlay").map((p) => p.key)).toEqual([key("leaf-003", "spine-01"), key("leaf-004", "spine-02")]);
    expect(ospf.pairs.filter((p) => p.layer === "physical")).toHaveLength(8);
    expect(filterUnderlay(g, { protocols: new Set(["bgp", "ospf"]), family: null })).toBe(g);
  });

  it("places the cards at the places of the physical layout and adds a line for each underlay pair", () => {
    const phys = layoutMap(g, new Set(), "physical");
    const under = layoutMap(g, new Set(), "underlay");
    expect(sameCards(phys, under)).toBe(true);
    const positions = (cards: typeof phys.cards) => cards.map(({ id, x, y, w, h }) => [id, x, y, w, h]);
    expect(positions(under.cards)).toEqual(positions(phys.cards));
    expect(under.lines.filter((l) => l.layer === "underlay").map((l) => l.key).sort()).toEqual([
      key("leaf-001", "spine-01"), key("leaf-002", "spine-01"), key("leaf-003", "spine-01"), key("leaf-004", "spine-02"),
    ].sort());
    expect(phys.lines.some((l) => l.layer === "underlay")).toBe(false);
    expect(under.lines.filter((l) => l.layer === "underlay")).toHaveLength(4);
    expect(layoutMap(g, new Set(), "overlay").lines.some((l) => l.layer === "underlay")).toBe(false);
  });

  it("marks no underlay pair of a path", () => {
    const path: MapPath = { index: 0, devices: ["leaf-001", "spine-01"], hops: [["leaf-001", "spine-01"]], outcome: "deliver", source: null, destination: null, exit: null };
    const marks = pathMarks(g, [path], null, "underlay");
    expect(marks.pairs.size).toBe(0);
    expect(marks.cards.has("d:leaf-001")).toBe(true);
  });

  it("gives the panel rows of a device from its side", () => {
    expect(panelSessions(g, "d:spine-01").map((r) => [r.farLabel, r.protocol, r.families.join(","), r.near, r.farEnd, r.state, r.words])).toEqual([
      ["leaf-001", "BGP", "ipv4-unicast", "10.0.0.2", "10.0.0.1", "up", "up"],
      ["leaf-001", "BGP", "ipv6-unicast", "10.0.0.2", "10.0.0.1", "up", "up"],
      ["leaf-002", "BGP", "ipv4-unicast", "10.0.0.2", "10.0.0.1", "down", "down"],
      ["leaf-003", "OSPF", "", "eth2", "eth1", "down", "INIT"],
    ]);
    expect(panelSessions(g, "d:leaf-004")).toMatchObject([{ protocol: "OSPF", state: "unknown", words: "unknown" }]);
  });

  it("reads the topology of a scope with the layer underlay", async () => {
    const calls: Record<string, string>[] = [];
    const t = withUnderlay();
    const api: ScopeApi = {
      deviceTotal: async () => 6,
      devicesWhere: async () => ({ devices: [], total: 0 }),
      topology: async (p) => {
        calls.push(p);
        return t;
      },
      endpointCounts: async () => new Map(),
      outside: async () => [],
      paths: async () => [],
    };
    await resolveScope({ kind: "twin" }, api, null, null);
    expect(calls).toEqual([{ layer: MAP_LAYERS }]);
    expect(MAP_LAYERS.split(",")).toContain("underlay");
    const served = "snapshot-2026-12-30-010000";
    const snapshot = { ...t, twin: { ...t.twin, id: served } };
    const request = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ ...snapshot, layers: ["physical"], edges: t.edges.filter((e) => e.layer === "physical") }))
      .mockResolvedValueOnce(Response.json({ ...snapshot, layers: ["overlay", "underlay"], edges: t.edges.filter((e) => e.layer !== "physical") }));
    vi.stubGlobal("fetch", request);
    try {
      const signal = new AbortController().signal;
      const draw = await resolveScope({ kind: "twin" }, scopeApi("store", signal, true), null, null, false);
      if (draw.state !== "draw") throw new Error("Missing topology");
      const merged = await routingLayers(draw.topology, draw.devices, signal);
      expect(merged.nodes).toEqual(t.nodes);
      expect(merged.layers).toEqual(["physical", "overlay", "underlay"]);
      expect(request.mock.calls.map(([url]) => String(url))).toEqual([
        "/v1/twins/store/topology?layer=physical",
        "/v1/twins/" + served + "/topology?device=" + encodeURIComponent(draw.devices.join(",")) + "&layer=overlay%2Cunderlay",
      ]);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
