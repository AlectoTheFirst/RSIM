// Regression checks for UX, accessibility target sizes, busy submission
// guards, source read error visibility, and topology presentation helpers.
import { describe, expect, it } from "vitest";
import { SIZE } from "../src/theme";
import {
  MID_ZOOM,
  TEXT_ZOOM,
  cardMidLabel,
  cardNetworkSummary,
  cardRole,
  compactSpeed,
  mapLod,
  tierDisplayName,
} from "../src/topology/draw";
import { type MapNode, type TopoEdge, type TopologyOut, buildGraph } from "../src/topology/graph";
import { ROW_MAX, adaptiveRowMax, layoutMap } from "../src/topology/layout";
import { fabric } from "./topologyEstates";

describe("pointer target size tokens", () => {
  it("meets WCAG 2.2 AA 24px minimum target size for interactive controls", () => {
    expect(SIZE.targetMin).toBeGreaterThanOrEqual(24);
    expect(SIZE.chipButton).toBeGreaterThanOrEqual(24);
    expect(SIZE.button).toBeGreaterThanOrEqual(24);
    expect(SIZE.chip).toBeGreaterThanOrEqual(SIZE.chipButton);
  });
});

describe("topology redesign helpers", () => {
  it("selects progressive LOD tiers cleanly across overview, mid, and detail zooms", () => {
    expect(mapLod(0.25)).toBe("overview");
    expect(mapLod(MID_ZOOM)).toBe("mid");
    expect(mapLod(TEXT_ZOOM)).toBe("detail");
  });

  it("formats tier band display names and compact speeds cleanly", () => {
    expect(["wan", "edge", "core", "access", "endpoints"].map(tierDisplayName)).toEqual([
      "External",
      "Edge",
      "Core",
      "Access",
      "Endpoints",
    ]);
    expect([compactSpeed(100), compactSpeed(1000), compactSpeed(2500), compactSpeed(10000)]).toEqual([
      "100M",
      "1G",
      "2.5G",
      "10G",
    ]);
  });

  it("derives card roles strictly from topology attributes and hypervisor hosts", () => {
    const dev = (extra: Partial<MapNode> = {}): MapNode => ({
      id: "d:a",
      kind: "device",
      label: "a",
      device: "a",
      count: null,
      functions: 1,
      hatch: false,
      edge: false,
      router: false,
      ...extra,
    });
    expect(cardRole(dev())).toBe("switch");
    expect(cardRole(dev({ router: true }))).toBe("router");
    expect(cardRole(dev({ edge: true, router: true }))).toBe("edge");
    expect(cardRole(dev(), new Set(["a"]))).toBe("host");
    expect(cardRole(dev({ kind: "outside", hatch: true }))).toBe("external");
    expect(cardMidLabel(dev({ label: "ams-core-router-01" }), 10)).toBe("ams-core-…");
  });

  it("summarizes collected network state per layer without collection-health fields", () => {
    const base = fabric(2, 2, 0).topology;
    const underlayEdge = (a: string, b: string, state: string): TopoEdge => ({
      id: `underlay:${a}|${b}`,
      layer: "underlay",
      from: a,
      to: b,
      facts: {
        sessions: [
          {
            vrf: "default",
            families: ["ipv4-unicast"],
            a: { device: a, address: "10.0.0.1", state: state === "up" ? "Established" : "Idle" },
            b: { device: b, address: "10.0.0.2", state: state === "up" ? "Established" : "Idle" },
            state,
            cause: "",
            pairing: "paired",
          },
        ],
        adjacencies: [],
      },
      provenance: [],
      claims: {},
      branches: [],
      overlay: null,
    });
    const topo: TopologyOut = {
      ...base,
      layers: ["physical", "underlay"],
      edges: [...base.edges, underlayEdge("leaf-001", "spine-01", "up"), underlayEdge("leaf-002", "spine-01", "down")],
    };
    const g = buildGraph({ topology: topo });
    // Physical healthy device has no fabricated green dot
    const phys = cardNetworkSummary(g, "d:leaf-001", "physical", "nxos");
    expect(phys.state).toBeNull();
    expect(phys.subtitle).toContain("nxos");
    // Underlay reports collected BGP session state accurately
    const up = cardNetworkSummary(g, "d:leaf-001", "underlay", "nxos");
    expect(up.state).toBe("up");
    expect(up.peekFacts[0]).toBe("BGP 1 up");
    const down = cardNetworkSummary(g, "d:leaf-002", "underlay", "nxos");
    expect(down.state).toBe("down");
    expect(down.subtitle).toBe("BGP 1 down");
  });

  it("balances medium estates with adaptiveRowMax while preserving default ROW_MAX", () => {
    const small = buildGraph({ topology: fabric(2, 4, 0).topology });
    expect(adaptiveRowMax(small)).toBe(ROW_MAX);
    const medium = buildGraph({ topology: fabric(4, 16, 64).topology, endpoints: fabric(4, 16, 64).counts });
    const rowMax = adaptiveRowMax(medium);
    expect(rowMax).toBe(10);
    const l = layoutMap(medium, new Set(), "physical", rowMax);
    const leafRows = new Set(l.cards.filter((c) => c.node.kind === "device" && c.rank === 1).map((c) => c.row));
    expect(leafRows.size).toBe(2);
  });
});
