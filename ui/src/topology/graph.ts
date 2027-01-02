// The map graph of the Topology view from the answers of the API: the
// devices, the cards of endpoints and of neighbours outside the twin, and
// one pair for each 2 nodes and layer with the links or tunnels between them.
import type { components } from "../api/schema";

export type TopologyOut = components["schemas"]["TopologyOut"];
export type TopoEdge = components["schemas"]["TopoEdge"];
export type TopoNode = components["schemas"]["TopoNode"];

export type Layer = "physical" | "overlay" | "underlay";
export const LAYERS: readonly Layer[] = ["physical", "overlay", "underlay"];

/** The protocols of the layer `underlay`. */
export type Protocol = "bgp" | "ospf";
export const PROTOCOLS: readonly Protocol[] = ["bgp", "ospf"];

/** The kind of a card: a device of the twin, a transport network of the twin, an endpoint of a path, the other endpoints of a device, a neighbour outside the twin, a tunnel peer outside the twin. */
export type NodeKind = "device" | "network" | "endpoint" | "endpoints" | "outside" | "peer";

/** Whether a node of the API is a device of the twin: a device or a transport network. */
export const isTwinDevice = (n: { kind: string }) => n.kind === "device" || n.kind === "network";

export interface MapNode {
  /** `d:<device>`, `e:<device>:<label>`, `g:<device>`, `o:<neighbour>` or `p:<node of the API>`. */
  id: string;
  kind: NodeKind;
  /** The name on the card: the device, the endpoint, the neighbour; empty for `endpoints`. */
  label: string;
  /** The device of a device card, or the device that an endpoint card hangs from; null for `outside`. */
  device: string | null;
  /** The number of endpoints of an `endpoints` card, else null. */
  count: number | null;
  /** The number of functions of a device, from the API, else null. */
  functions: number | null;
  /** Whether the card has the hatch: a node outside the twin. */
  hatch: boolean;
  /** Whether the device has an exit interface at the edge of the twin. */
  edge: boolean;
  /** Whether the device performs layer 3 routing. */
  router: boolean;
}

export interface LinkEnd {
  /** The port name, or null when the API does not name it. */
  port: string | null;
  /** The sub-interfaces of the port that the link carries, `<port>.<number>`, by name. */
  subports: string[];
  speedMbps: number | null;
  fullDuplex: boolean | null;
}

/** One link of a pair: the end at `pair.a` and the end at `pair.b`. */
export interface LinkFact {
  a: LinkEnd;
  b: LinkEnd;
  /** The subjects of the API for this link, `<egress> to <peer>`, one for each direction. */
  subjects: string[];
}

export interface Tunnel {
  encap: string;
  /** The name of a WireGuard peer, else empty. */
  name: string;
  source: string;
  peer: string;
  /** The UDP port of a WireGuard endpoint, else null. */
  port: number | null;
  peerFrom: string;
  vnis: number[];
}

/** One side of a BGP session: the device, its address and the state words of its session rows. */
export interface BgpSide {
  device: string;
  address: string;
  state: string;
}

/** A BGP session of the default VRF between the devices of a pair, with the side `a` at `pair.a`. */
export interface BgpSession {
  families: string[];
  a: BgpSide;
  b: BgpSide;
  /** `up`, `down` or `unknown`. */
  state: string;
  cause: string;
  pairing: string;
}

/** One side of an OSPF adjacency: the device, the interface, the router ID of the neighbour and the state word. */
export interface OspfSide {
  device: string;
  vrf: string;
  process: string;
  interface: string;
  neighbor: string;
  state: string;
}

/** An OSPF adjacency between the devices of a pair, with the side `a` at `pair.a`. */
export interface OspfAdjacency {
  a: OspfSide;
  b: OspfSide;
  pairing: string;
}

/** The lines between 2 nodes in one layer: one line on the map. */
export interface Pair {
  /** `<layer>|<a>|<b>` with `a` before `b`. */
  key: string;
  layer: Layer;
  a: string;
  b: string;
  /** The links, in the order of their ports. */
  links: LinkFact[];
  /** The tunnels of an overlay pair, both directions. */
  tunnels: Tunnel[];
  /** The BGP sessions of an underlay pair. */
  sessions: BgpSession[];
  /** The OSPF adjacencies of an underlay pair. */
  adjacencies: OspfAdjacency[];
  /** The ids of the edges of the API. */
  edges: string[];
  /** The result of the claim `link-speed-duplex` when the API gives it. */
  claim: string | null;
  /** Whether a link or a tunnel leaves the twin: a link to an `outside` card. */
  dashed: boolean;
  /** A hop of a path between 2 devices with no link of the API. */
  hop: boolean;
}

export interface MapGraph {
  /** The nodes in the order: devices and transport networks, tunnel peers, outside, endpoint cards. */
  nodes: MapNode[];
  pairs: Pair[];
  node: Map<string, MapNode>;
  pair: Map<string, Pair>;
  /** The keys of the pairs of each node. */
  pairsOf: Map<string, string[]>;
}

export const deviceId = (d: string) => `d:${d}`;
export const groupId = (d: string) => `g:${d}`;
export const endpointId = (d: string, label: string) => `e:${encodeURIComponent(d)}:${encodeURIComponent(label)}`;
export const outsideId = (n: string) => `o:${n}`;
export const peerId = (n: string) => `p:${n}`;

/** The card id of a node of the API: `p:<id>` for a node of the kind `peer`, else the device card. */
export function apiNodeId(nodes: readonly { id: string; kind: string }[]): (id: string) => string {
  const peers = new Set(nodes.filter((n) => n.kind === "peer").map((n) => n.id));
  return (id) => (peers.has(id) ? peerId(id) : deviceId(id));
}

export function pairKey(layer: Layer, x: string, y: string): string {
  const [a, b] = x <= y ? [x, y] : [y, x];
  return `${layer}|${a}|${b}`;
}

/** Compares 2 names with the digit runs as numbers, then as text: `leaf2` before `leaf10`. */
export function natural(x: string, y: string): number {
  const re = /(\d+)|(\D+)/g;
  const px = x.match(re) ?? [];
  const py = y.match(re) ?? [];
  const n = Math.min(px.length, py.length);
  for (let i = 0; i < n; i++) {
    const a = px[i]!;
    const b = py[i]!;
    if (a === b) continue;
    const da = /^\d/.test(a);
    const db = /^\d/.test(b);
    if (da && db) {
      const d = Number(a) - Number(b);
      if (d !== 0) return d;
      if (a.length !== b.length) return a.length - b.length;
    }
    return a < b ? -1 : 1;
  }
  if (px.length !== py.length) return px.length - py.length;
  return x < y ? -1 : x > y ? 1 : 0;
}

/** The port of a function id of a device: the name after `out/`, `in/` or `handoff/`, or between `port/` and its last part; else the id without the device. */
export function portOf(fn: string, device: string): string {
  const rest = fn.startsWith(`${device}/`) ? fn.slice(device.length + 1) : fn;
  const m = /^(?:out|in|handoff)\/(.+)$/.exec(rest) ?? /^port\/(.+?)(?:\/(?:in|out|stp))?$/.exec(rest);
  return m ? m[1]! : rest;
}

interface RawEnd {
  speed_mbps?: number | null;
  full_duplex?: boolean | null;
}

interface RawLink {
  link?: string;
  local?: RawEnd | null;
  remote?: RawEnd | null;
}

interface RawTunnel {
  encap?: string;
  name?: string | null;
  source?: string | null;
  peer?: string | null;
  port?: number | null;
  peer_from?: string;
  vnis?: number[];
}

/** The egress port of a function id of a device: the name before `/out` or after `out/`, else null. */
export function egressPort(fn: string, device: string): string | null {
  const rest = fn.startsWith(`${device}/`) ? fn.slice(device.length + 1) : fn;
  const m = /^out\/(.+)$/.exec(rest) ?? /^(.+)\/out$/.exec(rest);
  return m ? m[1]! : null;
}

/** The guest NICs of the table `guests` with an endpoint, as endpoint cards on the port of their node. */
export function guestsOf(columns: readonly string[], rows: readonly unknown[][]): PathEndpoint[] {
  const at = (name: string) => columns.indexOf(name);
  const [d, e, p] = [at("device"), at("endpoint"), at("port")];
  if (d < 0 || e < 0 || p < 0) return [];
  const out: PathEndpoint[] = [];
  for (const r of rows) {
    const device = r[d];
    const label = r[e];
    const port = r[p];
    if (typeof device !== "string" || typeof label !== "string") continue;
    out.push({ label, device, port: typeof port === "string" ? port : null });
  }
  return out;
}

/** The physical port of a port name: the name without a sub-interface number `.<number>`. */
export function basePort(port: string): string {
  const m = /^(.+)\.\d+$/.exec(port);
  return m ? m[1]! : port;
}

function end(port: string | null, e: RawEnd | null | undefined): LinkEnd {
  const base = port === null ? null : basePort(port);
  return { port: base, subports: port !== null && port !== base ? [port] : [], speedMbps: e?.speed_mbps ?? null, fullDuplex: e?.full_duplex ?? null };
}

/** Joins 2 views of one end: a known value wins. */
function joinEnd(x: LinkEnd, y: LinkEnd): LinkEnd {
  const subports = [...new Set([...x.subports, ...y.subports])].sort(natural);
  return { port: x.port ?? y.port, subports, speedMbps: x.speedMbps ?? y.speedMbps, fullDuplex: x.fullDuplex ?? y.fullDuplex };
}

/** A link end with only a port name. */
export function portEnd(port: string | null): LinkEnd {
  return end(port, null);
}

/**
 * The links of a physical edge between the devices `a` and `b` (`a` before
 * `b`): the 2 directions of one link, `a/out/p to b/in/q` and
 * `b/out/q to a/in/p`, and the sub-interfaces `p.<number>` of a port are one
 * link.
 */
export function linksOfEdge(facts: unknown, a: string, b: string): LinkFact[] {
  const raw = (facts as { links?: RawLink[] } | null)?.links ?? [];
  const byPorts = new Map<string, LinkFact>();
  for (const l of raw) {
    const subject = l.link ?? "";
    const [from, to] = subject.split(" to ");
    if (from === undefined || to === undefined) continue;
    const fromA = from.startsWith(`${a}/`) && to.startsWith(`${b}/`);
    const fromB = from.startsWith(`${b}/`) && to.startsWith(`${a}/`);
    if (!fromA && !fromB) continue;
    const pa = portOf(fromA ? from : to, a);
    const pb = portOf(fromA ? to : from, b);
    const ea = end(pa, fromA ? l.local : l.remote);
    const eb = end(pb, fromA ? l.remote : l.local);
    const k = `${ea.port}\u0000${eb.port}`;
    const had = byPorts.get(k);
    if (had) {
      had.a = joinEnd(had.a, ea);
      had.b = joinEnd(had.b, eb);
      had.subjects.push(subject);
    } else {
      byPorts.set(k, { a: ea, b: eb, subjects: [subject] });
    }
  }
  return [...byPorts.values()].sort((x, y) => natural(x.a.port ?? "", y.a.port ?? "") || natural(x.b.port ?? "", y.b.port ?? ""));
}

function tunnelsOf(facts: unknown): Tunnel[] {
  const raw = (facts as { tunnels?: RawTunnel[] } | null)?.tunnels ?? [];
  return raw.map((t) => ({
    encap: t.encap ?? "",
    name: t.name ?? "",
    source: t.source ?? "",
    peer: t.peer ?? "",
    port: t.port ?? null,
    peerFrom: t.peer_from ?? "",
    vnis: t.vnis ?? [],
  }));
}

const text = (v: unknown, none = "unknown") => (typeof v === "string" && v !== "" ? v : none);

function bgpSide(v: unknown): BgpSide {
  const s = (v ?? {}) as Record<string, unknown>;
  return { device: text(s["device"], ""), address: text(s["address"]), state: text(s["state"]) };
}

function ospfSide(v: unknown): OspfSide {
  const s = (v ?? {}) as Record<string, unknown>;
  return {
    device: text(s["device"], ""),
    vrf: text(s["vrf"]),
    process: text(s["process"]),
    interface: text(s["interface"]),
    neighbor: text(s["neighbor"]),
    state: text(s["state"]),
  };
}

/** The BGP sessions of an underlay edge, with the side `a` on the device `a`. */
export function sessionsOf(facts: unknown, a: string): BgpSession[] {
  const raw = (facts as { sessions?: Record<string, unknown>[] } | null)?.sessions ?? [];
  return raw.map((s) => {
    const x = bgpSide(s["a"]);
    const y = bgpSide(s["b"]);
    const families = Array.isArray(s["families"]) ? s["families"].filter((f): f is string => typeof f === "string") : [];
    const [sa, sb] = x.device === a || y.device !== a ? [x, y] : [y, x];
    return { families, a: sa, b: sb, state: text(s["state"]), cause: text(s["cause"], ""), pairing: text(s["pairing"]) };
  });
}

/** The OSPF adjacencies of an underlay edge, with the side `a` on the device `a`. */
export function adjacenciesOf(facts: unknown, a: string): OspfAdjacency[] {
  const raw = (facts as { adjacencies?: Record<string, unknown>[] } | null)?.adjacencies ?? [];
  return raw.map((j) => {
    const x = ospfSide(j["a"]);
    const y = ospfSide(j["b"]);
    const [sa, sb] = x.device === a || y.device !== a ? [x, y] : [y, x];
    return { a: sa, b: sb, pairing: text(j["pairing"]) };
  });
}

/** True if an OSPF neighbour state word is a normal 2-Way DROTHER state (RFC 2328 §10.4). */
function isTwoWayDrother(word: string): boolean {
  const w = word.toLowerCase().trim();
  return (w.startsWith("2way/") || w.startsWith("2-way/") || w.startsWith("two-way/")) && w.endsWith("/drother");
}

/** The state of an OSPF side: `up` for a state word that starts with `full` or is `2WAY/DROTHER`, `unknown`, else `down`. */
export function ospfState(word: string): "up" | "down" | "unknown" {
  const w = word.toLowerCase();
  if (w === "unknown") return "unknown";
  if (w.startsWith("full") || isTwoWayDrother(w)) return "up";
  return "down";
}

/** The state of an OSPF adjacency: `down` when a side is down, else `unknown` when a side is unknown, else `up`. */
export function adjacencyState(j: OspfAdjacency): "up" | "down" | "unknown" {
  const s = [ospfState(j.a.state), ospfState(j.b.state)];
  if (s.includes("down")) return "down";
  if (s.includes("unknown")) return "unknown";
  // Two DROTHER peers on a broadcast segment normally settle in 2WAY/DROTHER;
  // a mismatch between 2WAY/DROTHER and FULL is not a healthy adjacency.
  if (isTwoWayDrother(j.a.state) !== isTwoWayDrother(j.b.state)) return "down";
  return "up";
}

/** A mismatched adjacency needs both individually healthy states. */
export function downWords(a: string, b: string): string[] {
  const failed = [a, b].filter((w) => ospfState(w) === "down");
  return failed.length ? failed : [a, b];
}

/** The state of a BGP session: `up`, `down` or `unknown`. */
export function sessionState(s: BgpSession): "up" | "down" | "unknown" {
  return s.state === "up" || s.state === "down" ? s.state : "unknown";
}

/**
 * The state mark of an underlay pair: `down` with the state words of each
 * session and adjacency that is down, else `unknown` when one is unknown,
 * else null.
 */
export function underlayMark(p: Pair): { state: "down"; words: string[] } | { state: "unknown" } | null {
  const words = new Set<string>();
  let unknown = false;
  let down = false;
  for (const s of p.sessions) {
    const st = sessionState(s);
    if (st === "down") {
      down = true;
      words.add("down");
    } else if (st === "unknown") unknown = true;
  }
  for (const j of p.adjacencies) {
    const st = adjacencyState(j);
    if (st === "down") {
      down = true;
      for (const w of downWords(j.a.state, j.b.state)) words.add(w);
    } else if (st === "unknown") unknown = true;
  }
  if (down) return { state: "down", words: [...words].sort(natural) };
  return unknown ? { state: "unknown" } : null;
}

/** The state of an underlay pair. It is `down` or `unknown` with a state mark, else `up`. */
export function pairState(p: Pair): "up" | "down" | "unknown" {
  return underlayMark(p)?.state ?? "up";
}

/** The filter of the layer `underlay`: the protocols, and the BGP families or null for each family. */
export interface UnderlayFilter {
  protocols: ReadonlySet<Protocol>;
  family: string | null;
}

/**
 * The graph with the sessions and adjacencies of each underlay pair that the
 * filter keeps, with no underlay pair that has none left. The nodes and the
 * pairs of the other layers stay.
 */
export function filterUnderlay(g: MapGraph, f: UnderlayFilter): MapGraph {
  const pairs: Pair[] = [];
  let changed = false;
  for (const p of g.pairs) {
    if (p.layer !== "underlay") {
      pairs.push(p);
      continue;
    }
    const sessions = f.protocols.has("bgp") ? (f.family === null ? p.sessions : p.sessions.filter((s) => s.families.includes(f.family!))) : [];
    const adjacencies = f.protocols.has("ospf") ? p.adjacencies : [];
    if (sessions.length === p.sessions.length && adjacencies.length === p.adjacencies.length) {
      pairs.push(p);
      continue;
    }
    changed = true;
    if (sessions.length + adjacencies.length > 0) pairs.push({ ...p, sessions, adjacencies });
  }
  if (!changed) return g;
  const pair = new Map(pairs.map((p) => [p.key, p]));
  const pairsOf = new Map<string, string[]>();
  for (const p of pairs) {
    for (const id of [p.a, p.b]) {
      const l = pairsOf.get(id);
      if (l) l.push(p.key);
      else pairsOf.set(id, [p.key]);
    }
  }
  return { nodes: g.nodes, node: g.node, pairs, pair, pairsOf };
}

/** A row of the table `neighbours`: a neighbour outside the twin seen by a device. */
export interface OutsideNeighbour {
  device: string;
  port: string | null;
  neighbour: string;
  remotePort: string | null;
}

/** The rows of the table `neighbours` by their columns. */
export function neighboursOf(columns: readonly string[], rows: readonly unknown[][]): OutsideNeighbour[] {
  const at = (n: string) => columns.indexOf(n);
  const [d, p, n, r] = [at("device"), at("port"), at("neighbour"), at("remote_port")];
  const text = (v: unknown) => (typeof v === "string" && v !== "" ? v : null);
  const out: OutsideNeighbour[] = [];
  for (const row of rows) {
    const device = text(row[d]);
    const neighbour = text(row[n]);
    if (device === null || neighbour === null) continue;
    out.push({ device, port: text(row[p]), neighbour, remotePort: text(row[r]) });
  }
  return out;
}

/** The counts of the verb `unique` with the column `device`: the endpoints of each device. */
export function countsOf(columns: readonly string[], rows: readonly unknown[][]): Map<string, number> {
  const d = columns.indexOf("device");
  const c = columns.indexOf("count");
  const out = new Map<string, number>();
  for (const row of rows) {
    const device = row[d];
    const n = row[c];
    if (typeof device === "string" && typeof n === "number") out.set(device, (out.get(device) ?? 0) + n);
  }
  return out;
}

/** An endpoint card of a path: its name and the device and port where it attaches. */
export interface PathEndpoint {
  label: string;
  device: string;
  port: string | null;
}

/** The exit of a path: the device, the egress port and the tunnel peer of the outer packet, a node of the API. */
export interface PathExit {
  device: string;
  port: string | null;
  peer: string | null;
}

/** A boundary marker for a trace, separate from discovered neighbours and tunnel peers. */
export function exitId(exit: PathExit): string {
  return exit.peer === null ? "exit:" + JSON.stringify([exit.device, exit.port]) : peerId(exit.peer);
}

export interface GraphInput {
  topology: TopologyOut;
  /** The endpoints of each device (attachment records), for the `endpoints` cards. */
  endpoints?: ReadonlyMap<string, number>;
  /** The neighbours outside the twin of the devices of the map. */
  outside?: readonly OutsideNeighbour[];
  /** The endpoints of the paths of the query. */
  pathEndpoints?: readonly PathEndpoint[];
  /** The hops of the paths of the query between 2 devices. */
  pathHops?: readonly (readonly [string, string])[];
  /** The exits of the paths of the query into a tunnel to a peer. */
  pathExits?: readonly PathExit[];
}

/** The map graph of a topology answer at the device level. */
export function buildGraph(input: GraphInput): MapGraph {
  const nodes: MapNode[] = [];
  const node = new Map<string, MapNode>();
  const add = (n: MapNode) => {
    if (node.has(n.id)) return;
    node.set(n.id, n);
    nodes.push(n);
  };
  const devices = input.topology.nodes
    .filter(isTwinDevice)
    .map((n) => ({
      name: n.device ?? n.id,
      functions: n.functions ?? null,
      kind: n.kind === "network" ? ("network" as const) : ("device" as const),
      edge: n.edge === true,
      router: n.router === true,
    }))
    .sort((x, y) => natural(x.name, y.name));
  for (const d of devices) {
    add({ id: deviceId(d.name), kind: d.kind, label: d.name, device: d.name, count: null, functions: d.functions, hatch: false, edge: d.edge, router: d.router });
  }
  const idOf = apiNodeId(input.topology.nodes);
  const peers = input.topology.nodes.filter((n) => n.kind === "peer").sort((x, y) => natural(x.label, y.label) || natural(x.id, y.id));
  for (const n of peers) {
    add({ id: peerId(n.id), kind: "peer", label: n.label, device: null, count: null, functions: null, hatch: true, edge: false, router: false });
  }
  const pair = new Map<string, Pair>();
  const pairOf = (layer: Layer, x: string, y: string): Pair => {
    const key = pairKey(layer, x, y);
    let p = pair.get(key);
    if (!p) {
      const [a, b] = x <= y ? [x, y] : [y, x];
      p = { key, layer, a, b, links: [], tunnels: [], sessions: [], adjacencies: [], edges: [], claim: null, dashed: false, hop: false };
      pair.set(key, p);
    }
    return p;
  };
  for (const e of input.topology.edges) {
    const layer = LAYERS.find((l) => l === e.layer);
    if (layer === undefined) continue;
    const x = idOf(e.from);
    const y = idOf(e.to);
    if (!node.has(x) || !node.has(y) || x === y) continue;
    const p = pairOf(layer, x, y);
    p.edges.push(e.id);
    if (x.startsWith("p:") || y.startsWith("p:")) p.dashed = true;
    const [da, db] = p.a === x ? [e.from, e.to] : [e.to, e.from];
    if (layer === "physical") {
      p.links.push(...linksOfEdge(e.facts, da, db));
      const c = e.claims["link-speed-duplex"];
      if (c !== undefined) p.claim = c;
    } else if (layer === "overlay") {
      p.tunnels.push(...tunnelsOf(e.facts));
    } else {
      p.sessions.push(...sessionsOf(e.facts, da));
      p.adjacencies.push(...adjacenciesOf(e.facts, da));
    }
  }
  const outside = [...(input.outside ?? [])]
    .filter((o) => node.has(deviceId(o.device)))
    .sort((x, y) => natural(x.neighbour, y.neighbour) || natural(x.device, y.device) || natural(x.port ?? "", y.port ?? ""));
  for (const o of outside) {
    add({ id: outsideId(o.neighbour), kind: "outside", label: o.neighbour, device: null, count: null, functions: null, hatch: true, edge: false, router: false });
  }
  for (const o of outside) {
    const d = deviceId(o.device);
    const n = outsideId(o.neighbour);
    const p = pairOf("physical", d, n);
    p.dashed = true;
    const dev = portEnd(o.port);
    const far = portEnd(o.remotePort);
    p.links.push(p.a === d ? { a: dev, b: far, subjects: [] } : { a: far, b: dev, subjects: [] });
  }
  for (const [x, y] of input.pathHops ?? []) {
    const dx = deviceId(x);
    const dy = deviceId(y);
    if (dx === dy || !node.has(dx) || !node.has(dy)) continue;
    const key = pairKey("physical", dx, dy);
    if (!pair.has(key)) pairOf("physical", dx, dy).hop = true;
  }
  for (const x of input.pathExits ?? []) {
    const d = deviceId(x.device);
    const id = exitId(x);
    if (!node.has(d)) continue;
    if (x.peer === null && !node.has(id)) {
      add({ id, kind: "outside", label: x.port ? "Exit via " + x.port : "External network", device: null,
        count: null, functions: null, hatch: true, edge: false, router: false });
    }
    if (!node.has(id)) continue;
    const p = pairOf("physical", d, id);
    p.dashed = true;
    const port = x.port === null ? null : basePort(x.port);
    if (p.links.some((l) => (p.a === d ? l.a.port : l.b.port) === port)) continue;
    const dev = portEnd(x.port);
    const far = portEnd(null);
    p.links.push(p.a === d ? { a: dev, b: far, subjects: [] } : { a: far, b: dev, subjects: [] });
  }
  const ends = [...(input.pathEndpoints ?? [])]
    .filter((e) => node.has(deviceId(e.device)))
    .sort((x, y) => natural(x.device, y.device) || natural(x.label, y.label));
  for (const e of ends) {
    const id = endpointId(e.device, e.label);
    const fresh = !node.has(id);
    add({ id, kind: "endpoint", label: e.label, device: e.device, count: null, functions: null, hatch: false, edge: false, router: false });
    const p = pairOf("physical", deviceId(e.device), id);
    if (!fresh && p.links.some((l) => (p.a === id ? l.b.port : l.a.port) === (e.port === null ? null : basePort(e.port)))) continue;
    const dev = portEnd(e.port);
    const far = portEnd(null);
    p.links.push(p.a === id ? { a: far, b: dev, subjects: [] } : { a: dev, b: far, subjects: [] });
  }
  for (const d of devices) {
    const n = input.endpoints?.get(d.name) ?? 0;
    if (n <= 0) continue;
    const id = groupId(d.name);
    add({ id, kind: "endpoints", label: "", device: d.name, count: n, functions: null, hatch: false, edge: false, router: false });
    pairOf("physical", deviceId(d.name), id);
  }
  const pairs = [...pair.values()].sort((x, y) => (x.key < y.key ? -1 : x.key > y.key ? 1 : 0));
  const pairsOf = new Map<string, string[]>();
  for (const p of pairs) {
    for (const id of [p.a, p.b]) {
      const l = pairsOf.get(id);
      if (l) l.push(p.key);
      else pairsOf.set(id, [p.key]);
    }
  }
  return { nodes, pairs, node, pair, pairsOf };
}

/** The speed of a link end as text: `10 Gbit/s`, `100 Mbit/s`. */
export function speedText(mbps: number): string {
  return mbps >= 1000 && mbps % 1000 === 0 ? `${mbps / 1000} Gbit/s` : `${mbps} Mbit/s`;
}

/** The distinct known speeds of the links of a pair, in ascending order. */
export function speedsOf(p: Pair): number[] {
  const s = new Set<number>();
  for (const l of p.links) {
    if (l.a.speedMbps !== null) s.add(l.a.speedMbps);
    if (l.b.speedMbps !== null) s.add(l.b.speedMbps);
  }
  return [...s].sort((x, y) => x - y);
}

/** The number of lines that a pair stands for: its links, its tunnels, its sessions and adjacencies, or 1. */
export function linkCount(p: Pair): number {
  const n = p.layer === "overlay" ? p.tunnels.length : p.layer === "underlay" ? p.sessions.length + p.adjacencies.length : p.links.length;
  return Math.max(1, n);
}

/**
 * The label at the middle of the line of a pair, or null for none: the
 * number of links of a physical pair with more than one, the number of
 * tunnels of an overlay pair with the word, and `BGP` and `OSPF` of an
 * underlay pair with the number of its sessions and adjacencies.
 */
export function midLabel(p: Pair): string | null {
  if (p.layer === "physical") return p.links.length > 1 ? String(p.links.length) : null;
  if (p.layer === "overlay") {
    const n = p.tunnels.length;
    return n === 0 ? null : `${n} ${n === 1 ? "tunnel" : "tunnels"}`;
  }
  const parts: string[] = [];
  if (p.sessions.length > 0) parts.push(`BGP ${p.sessions.length}`);
  if (p.adjacencies.length > 0) parts.push(`OSPF ${p.adjacencies.length}`);
  return parts.length > 0 ? parts.join(", ") : null;
}
