// The parts of the map drawing with no drawing code: the text lines of a
// card, the classes of a line and of a card, the boxes of the port tags and
// of the labels at the middle of a line with no overlap, the rows of the
// panel, the requests of the Device field and of Export, and the keys and
// the wheel of the map.
import { SIZE, TYPE } from "../theme";
import { type Layer, type MapGraph, type MapNode, type Pair, adjacencyState, downWords, groupId, natural, pairState, sessionState, speedText, speedsOf } from "./graph";
import type { Line, LineEnd, MapLayout } from "./layout";
import { linksOf } from "./select";
import type { Scope } from "./scope";
import { type MapView, ZOOM_STEP, fitView, showsText } from "./view";
import type { TopologyOverlay } from "../whatif/model";

/** The places after which a long name wraps: after `/`, `-`, `.`, `_` or `:`. */
const BREAK = /[/\-._:]/;

/** The lines of a name of at most `max` characters each: a break after a separator, else at `max`. */
export function wrapName(name: string, max: number): string[] {
  const m = Math.max(1, max);
  const out: string[] = [];
  let rest = name;
  while (rest.length > m) {
    let cut = -1;
    for (let i = m - 1; i > 0; i--) {
      if (BREAK.test(rest[i]!)) {
        cut = i + 1;
        break;
      }
    }
    if (cut <= 0) cut = m;
    out.push(rest.slice(0, cut));
    rest = rest.slice(cut);
  }
  if (rest !== "" || out.length === 0) out.push(rest);
  return out;
}

export interface CardLine {
  text: string;
  /** `name` in the type value at the weight 600, `sub` in the type index in ink-muted. */
  kind: "name" | "sub";
}

/** The left inset of the text of a card: the padding, after the hatch strip of a card outside the twin. */
export function textInset(node: MapNode): number {
  return SIZE.mapCardPad + (node.hatch ? SIZE.hatchSquare : 0);
}

/** The most lines of text in a card. */
export const CARD_LINES = Math.floor(SIZE.mapCardHeight / SIZE.mapCardLine);

/**
 * The text of a card: the name in lines that fit the card, then the vendor
 * of a device when the lines leave room for it; the number of an
 * `endpoints` card with the word endpoints.
 */
export function cardLines(node: MapNode, vendor: string | null, width: number = SIZE.mapCard): CardLine[] {
  if (node.kind === "endpoints") {
    const n = node.count ?? 0;
    return [{ text: `${n} ${n === 1 ? "endpoint" : "endpoints"}`, kind: "name" }];
  }
  const inner = width - textInset(node) - SIZE.mapCardPad;
  const lines: CardLine[] = wrapName(node.label, Math.floor(inner / SIZE.valueChar)).map((text) => ({ text, kind: "name" }));
  if (vendor && node.kind === "device" && lines.length < CARD_LINES) lines.push({ text: vendor, kind: "sub" });
  return lines;
}

export interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

/** The width of a text of the type index with the padding of a tag. */
export function tagWidth(text: string): number {
  return text.length * SIZE.indexChar + 2 * SIZE.mapTagPad;
}

/** The box of a port tag beside the end of a line, outside its card. */
export function tagBox(end: LineEnd, text: string): Box {
  const w = tagWidth(text);
  const h = SIZE.mapTag;
  const g = SIZE.mapTagGap;
  switch (end.side) {
    case "bottom":
      return { x: end.x + g, y: end.y + g, w, h };
    case "top":
      return { x: end.x + g, y: end.y - g - h, w, h };
    case "left":
      return { x: end.x - g - w, y: end.y - g - h, w, h };
    case "right":
      return { x: end.x + g, y: end.y - g - h, w, h };
  }
}

/** The box of a label at the middle of a line. */
export function labelBox(line: Line, text: string): Box {
  const w = tagWidth(text);
  return { x: line.mid.x - w / 2, y: line.mid.y - SIZE.mapTag / 2, w, h: SIZE.mapTag };
}

/** The box of the number of links at the middle of a line. */
export function countBox(line: Line, count: number): Box {
  return labelBox(line, String(count));
}

/**
 * The classes of the line of a pair: its layer, `active` for a line of the
 * selected card or of the card under the pointer, `dashed` for a pair that
 * leaves the twin and `outside` for such a link, `path` for a pair of a
 * path, `whatif-down` for a link that a What-If layer takes down, and the
 * state of an underlay pair.
 */
export function lineClass(p: Pair, on: { active: boolean; path: boolean; whatIfDown: boolean }): string {
  const c = ["map-line", `layer-${p.layer}`];
  if (on.active) c.push("active");
  if (p.dashed) c.push("dashed");
  if (p.dashed && p.layer === "physical") c.push("outside");
  if (on.path) c.push("path");
  if (on.whatIfDown) c.push("whatif-down");
  if (p.layer === "underlay") c.push(`state-${pairState(p)}`);
  return c.join(" ");
}

/** The classes of a card: its kind, its marks of a path, of the pointer and of a What-If layer, `outside` for a card with the hatch, and `quiet`. */
export function cardClass(
  n: MapNode,
  on: { path: boolean; end: string | null; hover: boolean; quiet: boolean; whatIf: "down" | "edited" | null },
): string {
  const c = ["map-card", `kind-${n.kind}`];
  if (on.path) c.push("path");
  if (on.end) c.push(`end-${on.end}`);
  if (on.hover) c.push("hover");
  if (n.hatch) c.push("outside");
  if (on.quiet) c.push("quiet");
  if (on.whatIf) c.push(`whatif-${on.whatIf}`);
  return c.join(" ");
}

/** The box of the speed pill at the middle of a line: above a horizontal segment, at the right of a vertical one, after the box of the number. */
export function speedBox(line: Line, text: string, count: Box | null): Box {
  const w = text === "" ? 0 : tagWidth(text);
  const h = SIZE.mapTag;
  const g = SIZE.mapTagGap;
  if (line.mid.horizontal) return { x: line.mid.x - w / 2, y: line.mid.y - h / 2 - g - h, w, h };
  const left = count ? count.x + count.w : line.mid.x;
  return { x: left + g, y: line.mid.y - h / 2, w, h };
}

const CELL = 64;

/** The boxes placed on the map so far, for a test of overlap. */
export class Collider {
  private cells = new Map<string, Box[]>();

  private each(b: Box, f: (k: string) => boolean): boolean {
    const c0 = Math.floor(b.x / CELL);
    const c1 = Math.floor((b.x + b.w) / CELL);
    const r0 = Math.floor(b.y / CELL);
    const r1 = Math.floor((b.y + b.h) / CELL);
    for (let r = r0; r <= r1; r++) for (let c = c0; c <= c1; c++) if (f(`${c}:${r}`)) return true;
    return false;
  }

  /** Whether a box overlaps a placed box. */
  hits(b: Box): boolean {
    return this.each(b, (k) => (this.cells.get(k) ?? []).some((o) => b.x < o.x + o.w && o.x < b.x + b.w && b.y < o.y + o.h && o.y < b.y + b.h));
  }

  add(b: Box): void {
    this.each(b, (k) => {
      const l = this.cells.get(k);
      if (l) l.push(b);
      else this.cells.set(k, [b]);
      return false;
    });
  }

  /** Places a box when it overlaps no placed box; true when placed. */
  place(b: Box): boolean {
    if (this.hits(b)) return false;
    this.add(b);
    return true;
  }
}

/** One row of the list of links of a card in the panel. */
export interface PanelLink {
  /** The id of the card at the other end. */
  far: string;
  farLabel: string;
  /** The port at the card, or the source of a tunnel. */
  near: string | null;
  /** The port at the far card, or the peer address of a tunnel. */
  farPort: string | null;
  /** The speed of a link in Mbit/s, or the VNIs of a tunnel as text. */
  speed: number | null;
  vnis: string | null;
}

/** The rows of the links of a card in a layer: one row for each link or tunnel, by the name of the far card, with no row for an `endpoints` card. */
export function panelLinks(g: MapGraph, id: string, layer: Layer): PanelLink[] {
  const out: PanelLink[] = [];
  for (const c of linksOf(g, id, layer)) {
    if (g.node.get(c.far)?.kind === "endpoints") continue;
    const farLabel = g.node.get(c.far)?.label ?? c.far;
    if (layer === "overlay") {
      for (const t of c.pair.tunnels) {
        out.push({ far: c.far, farLabel, near: t.source || null, farPort: t.peer || null, speed: null, vnis: t.vnis.length ? t.vnis.join(", ") : null });
      }
      if (c.pair.tunnels.length === 0) out.push({ far: c.far, farLabel, near: null, farPort: null, speed: null, vnis: null });
      continue;
    }
    for (const l of c.links) out.push({ far: c.far, farLabel, near: l.near.port, farPort: l.far.port, speed: l.near.speedMbps ?? l.far.speedMbps, vnis: null });
    if (c.links.length === 0) out.push({ far: c.far, farLabel, near: null, farPort: null, speed: null, vnis: null });
  }
  return out;
}

/** One BGP session or OSPF adjacency of a card in the panel, from the side of the card. */
export interface PanelSession {
  /** The id of the card at the other end. */
  far: string;
  farLabel: string;
  protocol: "BGP" | "OSPF";
  /** The address families of a BGP session; empty for OSPF. */
  families: string[];
  /** The address of the card, or its OSPF interface. */
  near: string | null;
  /** The address of the far card, or its OSPF interface. */
  farEnd: string | null;
  state: "up" | "down" | "unknown";
  /** The state words: the session state, or the OSPF state of each side that is not up. */
  words: string;
}

const known = (v: string) => (v === "unknown" ? null : v);

/** The rows of the BGP sessions and OSPF adjacencies of a card in the layer underlay, by the name of the far card, BGP before OSPF. */
export function panelSessions(g: MapGraph, id: string): PanelSession[] {
  const out: PanelSession[] = [];
  for (const c of linksOf(g, id, "underlay")) {
    const farLabel = g.node.get(c.far)?.label ?? c.far;
    const near = c.pair.a === id;
    for (const s of c.pair.sessions) {
      const [n, f] = near ? [s.a, s.b] : [s.b, s.a];
      const state = sessionState(s);
      out.push({ far: c.far, farLabel, protocol: "BGP", families: s.families, near: known(n.address), farEnd: known(f.address), state, words: s.state });
    }
    for (const j of c.pair.adjacencies) {
      const [n, f] = near ? [j.a, j.b] : [j.b, j.a];
      const state = adjacencyState(j);
      const words = state === "down" ? downWords(n.state, f.state) : [state === "up" ? n.state : "unknown"];
      out.push({ far: c.far, farLabel, protocol: "OSPF", families: [], near: known(n.interface), farEnd: known(f.interface), state, words: [...new Set(words)].join(", ") });
    }
  }
  return out;
}

/** The speed of a panel row as text, or null when it is not known. */
export function speedOf(row: PanelLink): string | null {
  return row.speed === null ? null : speedText(row.speed);
}

/** One endpoint of a device in the panel: a row of the table `attachments`. */
export interface EndpointRow {
  host: string | null;
  address: string | null;
  interface: string | null;
}

/** The rows of an answer of the table `attachments`. */
export function endpointRowsOf(t: { columns: string[]; rows: unknown[][] }): EndpointRow[] {
  const at = (c: string) => t.columns.indexOf(c);
  const [h, a, i] = [at("host"), at("address"), at("interface")];
  const text = (v: unknown) => (v === null || v === undefined || v === "" ? null : String(v));
  return t.rows.map((r) => ({ host: h < 0 ? null : text(r[h]), address: a < 0 ? null : text(r[a]), interface: i < 0 ? null : text(r[i]) }));
}

/** One line of the endpoint list: the head of a group of one interface with its count, or an endpoint. */
export type EndpointItem = { kind: "interface"; interface: string | null; count: number } | { kind: "endpoint"; row: EndpointRow };

/** The lines of the endpoint list from rows sorted by interface: a head with its count before each run of rows of one interface. */
export function endpointItems(rows: EndpointRow[]): EndpointItem[] {
  const out: EndpointItem[] = [];
  let head: { kind: "interface"; interface: string | null; count: number } | null = null;
  rows.forEach((row, i) => {
    if (i === 0 || rows[i - 1]!.interface !== row.interface) {
      head = { kind: "interface", interface: row.interface, count: 0 };
      out.push(head);
    }
    head!.count++;
    out.push({ kind: "endpoint", row });
  });
  return out;
}

/** The query parameters of the options of the Device field: the devices whose name starts with the text, `limit` of them. */
export function devicePickParams(text: string, limit: number): Record<string, string> {
  const p: Record<string, string> = { columns: "device,vendor", sort: "device", limit: String(limit) };
  const t = text.trim();
  if (t) p["device.prefix"] = t;
  return p;
}

/** The options of the Device field from an answer of the table `devices`: the name and the vendor, each name once. */
export function devicePicks(t: { columns: string[]; rows: unknown[][] }): { name: string; vendor: string | null }[] {
  const d = t.columns.indexOf("device");
  const v = t.columns.indexOf("vendor");
  const seen = new Set<string>();
  const out: { name: string; vendor: string | null }[] = [];
  for (const r of t.rows) {
    const name = r[d];
    if (typeof name !== "string" || seen.has(name)) continue;
    seen.add(name);
    const vendor = v < 0 ? null : r[v];
    out.push({ name, vendor: typeof vendor === "string" && vendor ? vendor : null });
  }
  return out;
}

/** The vendor of each device from an answer of the table `devices`. */
export function vendorsOf(t: { columns: string[]; rows: unknown[][] }): Map<string, string> {
  const out = new Map<string, string>();
  for (const p of devicePicks(t)) if (p.vendor) out.set(p.name, p.vendor);
  return out;
}

/** The file forms of the topology of the API, with the name of each and the extension of its file. */
export const EXPORTS = [
  { format: "graphml", label: "GraphML", ext: "graphml" },
  { format: "mermaid", label: "Mermaid", ext: "mmd" },
  { format: "d2", label: "D2", ext: "d2" },
] as const;

/** The query parameters of the export of the scope of the map in a file form. */
export function exportParams(scope: Scope, devices: readonly string[], format: string): Record<string, string> {
  if (scope.kind === "twin") return { format };
  return { device: [...devices].sort(natural).join(","), format };
}

/** The drag of the map in screen pixels for an arrow key, or null for another key. */
export function panKey(key: string): [number, number] | null {
  const s = SIZE.mapPanStep;
  if (key === "ArrowLeft") return [s, 0];
  if (key === "ArrowRight") return [-s, 0];
  if (key === "ArrowUp") return [0, s];
  if (key === "ArrowDown") return [0, -s];
  return null;
}

/** The pixels of one line of a wheel event in line mode. */
const WHEEL_LINE = 16;
/** The wheel pixels of one zoom step. */
const WHEEL_STEP = 100;

/** The zoom factor of a wheel event: one zoom step for each 100 pixels, in for a scroll up. */
export function wheelFactor(deltaY: number, deltaMode: number): number {
  const px = deltaMode === 1 ? deltaY * WHEEL_LINE : deltaY;
  return Math.pow(ZOOM_STEP, -px / WHEEL_STEP);
}

/** The path data of the points of a line. */
export function pathData(pts: readonly number[]): string {
  let d = "";
  for (let i = 0; i < pts.length; i += 2) d += `${i === 0 ? "M" : "L"}${pts[i]} ${pts[i + 1]}`;
  return d;
}

/** The fact names of the panel by the column of the table `devices`. */
export const FACT_LABELS: Record<string, string> = {
  vendor: "Vendor",
  platform: "Platform",
  os_version: "OS version",
  serial: "Serial",
  management_address: "Address",
  collected_at: "Collected",
  store_device: "Store device",
};

/** The smallest zoom at which a card shows its text. */
export const TEXT_ZOOM = SIZE.mapTextMin / TYPE.value.size;

/** The progressive level-of-detail tier for a zoom factor. */
export type MapLod = "overview" | "mid" | "detail";

/** The smallest zoom at which mid-level single-line device names render. */
export const MID_ZOOM = 0.42;

export function mapLod(zoom: number): MapLod {
  if (showsText(zoom)) return "detail";
  if (zoom >= MID_ZOOM) return "mid";
  return "overview";
}

/** Display label for a tier band in the screen-space rail. */
export function tierDisplayName(label: string): string {
  switch (label) {
    case "wan":
      return "External";
    case "edge":
      return "Edge";
    case "core":
      return "Core";
    case "access":
      return "Access";
    case "endpoints":
      return "Endpoints";
    default:
      return label ? label[0]!.toUpperCase() + label.slice(1) : "";
  }
}

/** Role glyph kind for a card, derived strictly from topology node attributes. */
export type CardRole = "external" | "edge" | "router" | "switch" | "host" | "network" | "endpoint" | "endpoints";

export function cardRole(node: MapNode, hosts?: ReadonlySet<string>): CardRole {
  if (node.kind === "outside" || node.kind === "peer") return "external";
  if (node.kind === "network") return "network";
  if (node.kind === "endpoint") return "endpoint";
  if (node.kind === "endpoints") return "endpoints";
  if (node.device !== null && hosts?.has(node.device)) return "host";
  if (node.edge) return "edge";
  if (node.router) return "router";
  return "switch";
}

/** Compact link speed text for card subtitles (`10G`, `1G`, `2.5G`, `100M`). */
export function compactSpeed(mbps: number): string {
  if (mbps >= 1000) {
    const g = mbps / 1000;
    return `${Number.isInteger(g) ? g : g.toFixed(1)}G`;
  }
  return `${mbps}M`;
}

/** Truncated single-line label for mid-zoom cards. */
export function cardMidLabel(node: MapNode, maxChars: number): string {
  const raw = node.kind === "endpoints" ? `${node.count ?? 0} ep` : node.label;
  if (raw.length <= maxChars) return raw;
  return maxChars <= 1 ? raw.slice(0, 1) : `${raw.slice(0, maxChars - 1)}…`;
}

/** Collected network state mark for a card (no collection health or telemetry). */
export type CardNetworkState = "up" | "down" | "unknown" | "warn" | "tunnel" | null;

export interface CardNetworkSummary {
  subtitle: string | null;
  state: CardNetworkState;
  peekFacts: string[];
}

function hasLinkMismatch(p: Pair): boolean {
  if (p.claim !== null && p.claim !== "pass" && p.claim !== "ok" && p.claim !== "unknown") return true;
  for (const l of p.links) {
    if (l.a.speedMbps !== null && l.b.speedMbps !== null && l.a.speedMbps !== l.b.speedMbps) return true;
    if (l.a.fullDuplex !== null && l.b.fullDuplex !== null && l.a.fullDuplex !== l.b.fullDuplex) return true;
  }
  return false;
}

/**
 * Collected network summary for a card on the active layer: subtitle for detail
 * zoom, state mark strictly from collected network state (links, speeds,
 * speed/duplex claims, BGP/OSPF sessions, tunnels, What-If), and quick-peek facts.
 */
export function cardNetworkSummary(
  graph: MapGraph,
  id: string,
  layer: Layer,
  vendor: string | null,
  whatIf?: TopologyOverlay | null,
): CardNetworkSummary {
  const node = graph.node.get(id);
  if (!node) return { subtitle: vendor, state: null, peekFacts: [] };
  if (node.kind === "endpoints") {
    const n = node.count ?? 0;
    return { subtitle: null, state: null, peekFacts: [`${n} ${n === 1 ? "endpoint" : "endpoints"} on ${node.device ?? "device"}`] };
  }
  if (node.kind === "endpoint") {
    return { subtitle: null, state: null, peekFacts: node.device ? [`Attached to ${node.device}`] : [] };
  }

  const peekFacts: string[] = [];
  const devName = node.kind === "device" ? node.device : null;
  const downDevice = devName !== null && Boolean(whatIf?.downDevices.has(devName));
  const editedDevice = devName !== null && Boolean(whatIf?.editedDevices.has(devName));

  // Count physical links and speeds (excluding synthetic endpoint group attachments).
  let physLinks = 0;
  let physMismatch = false;
  const speeds = new Set<number>();
  for (const key of graph.pairsOf.get(id) ?? []) {
    const p = graph.pair.get(key);
    if (!p || p.layer !== "physical") continue;
    const far = p.a === id ? p.b : p.a;
    const farNode = graph.node.get(far);
    if (farNode?.kind === "endpoints" || farNode?.kind === "endpoint") continue;
    physLinks += Math.max(1, p.links.length);
    for (const s of speedsOf(p)) speeds.add(s);
    if (hasLinkMismatch(p)) physMismatch = true;
  }
  const maxSpeed = speeds.size > 0 ? Math.max(...speeds) : null;
  const endpointsNode = devName !== null ? graph.node.get(groupId(devName)) : undefined;
  const endpointCount = endpointsNode?.count ?? 0;

  if (layer === "underlay") {
    let bgpUp = 0;
    let bgpDown = 0;
    let bgpUnk = 0;
    let ospfUp = 0;
    let ospfDown = 0;
    let ospfUnk = 0;
    for (const key of graph.pairsOf.get(id) ?? []) {
      const p = graph.pair.get(key);
      if (!p || p.layer !== "underlay") continue;
      for (const s of p.sessions) {
        const st = sessionState(s);
        if (st === "up") bgpUp++;
        else if (st === "down") bgpDown++;
        else bgpUnk++;
      }
      for (const j of p.adjacencies) {
        const st = adjacencyState(j);
        if (st === "up") ospfUp++;
        else if (st === "down") ospfDown++;
        else ospfUnk++;
      }
    }
    const bgpTotal = bgpUp + bgpDown + bgpUnk;
    const ospfTotal = ospfUp + ospfDown + ospfUnk;
    const total = bgpTotal + ospfTotal;
    let state: CardNetworkState = null;
    if (downDevice || bgpDown + ospfDown > 0) state = "down";
    else if (editedDevice) state = "warn";
    else if (bgpUnk + ospfUnk > 0) state = "unknown";
    else if (total > 0) state = "up";

    if (bgpTotal > 0) {
      const parts: string[] = [];
      if (bgpUp > 0) parts.push(`${bgpUp} up`);
      if (bgpDown > 0) parts.push(`${bgpDown} down`);
      if (bgpUnk > 0) parts.push(`${bgpUnk} unknown`);
      peekFacts.push(`BGP ${parts.join(", ")}`);
    }
    if (ospfTotal > 0) {
      const parts: string[] = [];
      if (ospfUp > 0) parts.push(`${ospfUp} up`);
      if (ospfDown > 0) parts.push(`${ospfDown} down`);
      if (ospfUnk > 0) parts.push(`${ospfUnk} unknown`);
      peekFacts.push(`OSPF ${parts.join(", ")}`);
    }
    if (total === 0) peekFacts.push("No underlay sessions");
    const subParts: string[] = [];
    if (bgpTotal > 0) subParts.push(bgpDown > 0 ? `BGP ${bgpDown} down` : `BGP ${bgpTotal}`);
    if (ospfTotal > 0) subParts.push(ospfDown > 0 ? `OSPF ${ospfDown} down` : `OSPF ${ospfTotal}`);
    const subtitle = subParts.length > 0 ? subParts.join(" · ") : vendor;
    return { subtitle, state, peekFacts };
  }

  if (layer === "overlay") {
    let tunnels = 0;
    const encaps = new Set<string>();
    for (const key of graph.pairsOf.get(id) ?? []) {
      const p = graph.pair.get(key);
      if (!p || p.layer !== "overlay") continue;
      tunnels += p.tunnels.length;
      for (const t of p.tunnels) {
        const enc = t.encap.split("/").pop() ?? t.encap;
        if (enc) encaps.add(enc);
      }
    }
    let state: CardNetworkState = null;
    if (downDevice) state = "down";
    else if (editedDevice) state = "warn";
    else if (tunnels > 0) state = "tunnel";

    if (tunnels > 0) {
      const encText = encaps.size > 0 && encaps.size <= 2 ? ` · ${[...encaps].join(", ")}` : "";
      peekFacts.push(`${tunnels} ${tunnels === 1 ? "tunnel" : "tunnels"}${encText}`);
    } else {
      peekFacts.push("No overlay tunnels");
    }
    if (physLinks > 0) peekFacts.push(`${physLinks} physical ${physLinks === 1 ? "link" : "links"}`);
    const subtitle = tunnels > 0 ? `${tunnels} ${tunnels === 1 ? "tunnel" : "tunnels"}` : vendor;
    return { subtitle, state, peekFacts };
  }

  // Physical layer
  let state: CardNetworkState = null;
  if (downDevice) state = "down";
  else if (editedDevice || physMismatch) state = "warn";

  if (physLinks > 0) {
    const speedList = [...speeds].sort((a, b) => b - a).map(speedText);
    const speedSummary = speedList.length > 0 ? ` · ${speedList.slice(0, 2).join(", ")}` : "";
    peekFacts.push(`${physLinks} ${physLinks === 1 ? "link" : "links"}${speedSummary}`);
  } else {
    peekFacts.push("No physical links");
  }
  if (endpointCount > 0) peekFacts.push(`${endpointCount} ${endpointCount === 1 ? "endpoint" : "endpoints"}`);
  if (physMismatch) peekFacts.push("Speed or duplex mismatch");
  if (downDevice) peekFacts.push("What-If: device down");
  else if (editedDevice) peekFacts.push("What-If: edited");

  const subParts: string[] = [];
  if (vendor) subParts.push(vendor);
  if (maxSpeed !== null) subParts.push(compactSpeed(maxSpeed));
  else if (physLinks > 0) subParts.push(`${physLinks} ${physLinks === 1 ? "link" : "links"}`);
  return { subtitle: subParts.length > 0 ? subParts.join(" · ") : null, state, peekFacts };
}

/**
 * Focus path fits the marked cards. Otherwise show the whole map when its text shows at
 * that zoom; else the cards `focus`, or the whole map with no such card, at
 * the zoom that fits them and at least the zoom at which text shows,
 * centred.
 */
export function openView(layout: MapLayout, focus: readonly string[], w: number, h: number, focusPath = false): MapView {
  const whole = fitView(layout, w, h);
  if (!focusPath && showsText(whole.zoom)) return whole;
  const cards = focus.map((id) => layout.card.get(id)).filter((c) => c !== undefined);
  let r = { x: 0, y: 0, w: layout.width, h: layout.height };
  if (cards.length > 0) {
    const m = SIZE.mapMargin;
    const x0 = Math.min(...cards.map((c) => c.x)) - m;
    const y0 = Math.min(...cards.map((c) => c.y)) - m;
    const x1 = Math.max(...cards.map((c) => c.x + c.w)) + m;
    const y1 = Math.max(...cards.map((c) => c.y + c.h)) + m;
    r = { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
  }
  const zoom = Math.max(focusPath ? 0 : TEXT_ZOOM, Math.min(focusPath ? 1.5 : 1, w / Math.max(1, r.w), h / Math.max(1, r.h)));
  // A rectangle wider or higher than the window starts at its left or top edge.
  const x = r.w * zoom > w ? r.x : r.x + r.w / 2 - w / 2 / zoom;
  const y = r.h * zoom > h ? r.y : r.y + r.h / 2 - h / 2 / zoom;
  return { zoom, x, y };
}
