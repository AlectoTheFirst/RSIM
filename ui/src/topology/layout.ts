// The layout of the map: a rank for each device, each neighbour outside the
// twin and each tunnel peer from the link graph and the tunnels to the
// peers, rows of at most 32 cards, the endpoint cards in a stack below their
// device, and each line as horizontal and vertical segments from the border
// of one card to the border of the other.
import { SIZE } from "../theme";
import { type Layer, type MapGraph, type MapNode, type Pair, natural, pairKey } from "./graph";

/** The most cards of one row; a longer rank wraps. */
export const ROW_MAX = 32;

/**
 * Target cards per row for interactive viewing: keeps medium estates compact
 * and balanced on a widescreen canvas while letting very large fabrics pack
 * tightly.
 */
export function adaptiveRowMax(g: MapGraph): number {
  let devices = 0;
  for (const n of g.nodes) if (n.kind === "device" || n.kind === "network") devices++;
  if (devices <= 12) return ROW_MAX;
  if (devices <= 64) return 10;
  if (devices <= 160) return 14;
  return ROW_MAX;
}

export type Side = "top" | "bottom" | "left" | "right";

export interface Card {
  id: string;
  node: MapNode;
  x: number;
  y: number;
  w: number;
  h: number;
  /** The rank of a device or outside card from the top; the rank of its device for an endpoint card. */
  rank: number;
  /** The row on the map from the top, endpoint rows included. */
  row: number;
  col: number;
  /** The place in the stack below its device, 0 for a card that is not in a stack. */
  stack: number;
}

export interface LineEnd {
  x: number;
  y: number;
  side: Side;
}

export interface Line {
  /** The key of the pair. */
  key: string;
  layer: Layer;
  pair: Pair;
  /** The points as a flat list of x and y, from the card of `pair.a` to the card of `pair.b`. */
  pts: number[];
  /** The end at the card of `pair.a` and the end at the card of `pair.b`. */
  ends: [LineEnd, LineEnd];
  /** The middle of the line by its length, and whether the segment there is horizontal. */
  mid: { x: number; y: number; horizontal: boolean };
}

export interface TierBand {
  label: string;
  y: number;
  h: number;
}

export interface MapLayout {
  cards: Card[];
  card: Map<string, Card>;
  lines: Line[];
  line: Map<string, Line>;
  bands: TierBand[];
  width: number;
  height: number;
  /** The number of ranks of devices and outside cards. */
  ranks: number;
}

const W = SIZE.mapCard;
const W_MAX = SIZE.mapCardMax;
const H = SIZE.mapCardHeight;
const GAP_X = SIZE.mapColGap;
const GAP_Y = SIZE.mapRowGap;
const STACK_GAP = SIZE.mapStackGap;
const MARGIN = SIZE.mapMargin;
const BAND_PAD = SIZE.mapBandPad;
const BAND_LABEL = SIZE.mapBandLabel;
const TRACK = SIZE.mapTrack;
/** The tracks of a channel or a gutter on each side of its middle. */
const TRACKS_Y = Math.max(0, Math.floor(GAP_Y / 4 / TRACK));
const TRACKS_X = Math.max(0, Math.floor(GAP_X / 8 / TRACK));

const isStack = (n: MapNode) => n.kind === "endpoint" || n.kind === "endpoints";

/** Whether a pair places its cards: a physical pair, or a pair with a tunnel peer card. */
const places = (p: Pair) => p.layer === "physical" || p.a.startsWith("p:") || p.b.startsWith("p:");

/** The card width for a layout: fits the longest non-endpoints label with glyph and state mark up to `mapCardMax`. */
function cardWidth(nodes: readonly MapNode[]): number {
  let need: number = W;
  const chrome = SIZE.mapGlyph + SIZE.mapGlyphGap + SIZE.mapStateMark + SIZE.mapGlyphGap;
  for (const n of nodes) {
    if (n.kind === "endpoints") continue;
    const inset = SIZE.mapCardPad + (n.hatch ? SIZE.hatchSquare : 0);
    const extra = n.kind === "endpoint" ? 0 : chrome;
    const w = Math.ceil(n.label.length * SIZE.valueChar) + inset + SIZE.mapCardPad + extra;
    if (w > need) need = w;
  }
  return Math.min(W_MAX, need);
}

/**
 * Filters a graph to the nodes and pairs of the active layer. The layers
 * `physical` and `underlay` have the physical pairs and no tunnel peer
 * with no physical pair, so both have the same cards; `underlay` adds its
 * own pairs. The layer `overlay`, and no layer, have each node and the
 * physical and overlay pairs.
 */
function graphForLayer(g: MapGraph, layer?: Layer): MapGraph {
  const physicalNodes = new Set<string>();
  const pairs: Pair[] = [];
  for (const p of g.pairs) {
    if (p.layer === "physical") {
      physicalNodes.add(p.a);
      physicalNodes.add(p.b);
      pairs.push(p);
    } else if (layer !== "physical" && p.layer === (layer ?? "overlay")) {
      pairs.push(p);
    }
  }
  const nodes = layer === "physical" || layer === "underlay" ? g.nodes.filter((n) => !n.id.startsWith("p:") || physicalNodes.has(n.id)) : g.nodes;
  if (nodes.length === g.nodes.length && pairs.length === g.pairs.length) return g;
  const node = new Map(nodes.map((n) => [n.id, n]));
  const pair = new Map(pairs.map((p) => [p.key, p]));
  const pairsOf = new Map<string, string[]>();
  for (const p of pairs) {
    (pairsOf.get(p.a) ?? pairsOf.set(p.a, []).get(p.a)!).push(p.key);
    (pairsOf.get(p.b) ?? pairsOf.set(p.b, []).get(p.b)!).push(p.key);
  }
  return { nodes, node, pairs, pair, pairsOf };
}

/** The offset of track `i` from the middle, in the order 0, +1, -1, +2, -2, with `n` tracks on each side. */
function track(i: number, n: number): number {
  const k = i % (2 * n + 1);
  const step = Math.ceil(k / 2);
  return (k % 2 === 1 ? step : -step) * TRACK;
}

/** Devices at the edge of the twin: an exit interface, an outside neighbour, or a tunnel to an external peer. */
function edgeDevicesOf(g: MapGraph): Set<string> {
  const edges = new Set<string>();
  for (const n of g.nodes) {
    if (n.kind === "device" && n.edge) edges.add(n.id);
  }
  for (const p of g.pairs) {
    const a = g.node.get(p.a);
    const b = g.node.get(p.b);
    if (!a || !b) continue;
    if (a.kind === "device" && (b.kind === "outside" || b.kind === "peer")) edges.add(a.id);
    if (b.kind === "device" && (a.kind === "outside" || a.kind === "peer")) edges.add(b.id);
  }
  return edges;
}

/**
 * The rank of each device and outside node: the hops from the nearest device with endpoints, with those devices at the bottom.
 * A device of `hosts` with a link to a node that is not in `hosts` has the rank below the lowest such node.
 */
export function ranksOf(
  g: MapGraph,
  hosts: ReadonlySet<string> = new Set(),
  edges: ReadonlySet<string> = edgeDevicesOf(g),
): { rank: Map<string, number>; ranks: number } {
  const ranked = g.nodes.filter((n) => !isStack(n));
  const adj = new Map<string, string[]>();
  for (const n of ranked) adj.set(n.id, []);
  const sources = new Set<string>();
  for (const p of g.pairs) {
    if (!places(p)) continue;
    const a = g.node.get(p.a)!;
    const b = g.node.get(p.b)!;
    if (isStack(a)) sources.add(p.b);
    else if (isStack(b)) sources.add(p.a);
    else {
      adj.get(p.a)!.push(p.b);
      adj.get(p.b)!.push(p.a);
    }
  }
  const isHost = (id: string) => {
    const n = g.node.get(id)!;
    return n.kind === "device" && n.device !== null && hosts.has(n.device);
  };
  const below = new Map<string, string[]>();
  for (const n of ranked) {
    if (!isHost(n.id)) continue;
    const up = adj.get(n.id)!.filter((m) => !isHost(m));
    if (up.length > 0) below.set(n.id, up);
  }
  if (below.size) {
    for (const [id, neighbours] of adj) {
      adj.set(id, below.has(id) ? [] : neighbours.filter((n) => !below.has(n)));
    }
  }
  for (const [h, up] of below) {
    sources.delete(h);
    for (const m of up) sources.add(m);
  }
  // A device with endpoints that serves 2 or more degree-1 access devices (with at least 1 having endpoints) is a distribution uplink.
  for (const u of [...sources]) {
    const neighbours = adj.get(u) ?? [];
    let activeLeaves = 0;
    let accessLeaves = 0;
    for (const m of neighbours) {
      if ((adj.get(m)?.length ?? 0) !== 1) continue;
      const mn = g.node.get(m)!;
      if (mn.kind !== "device" || edges.has(m)) continue;
      if (sources.has(m)) {
        activeLeaves++;
        accessLeaves++;
      } else if (!mn.router) {
        accessLeaves++;
      }
    }
    if (activeLeaves >= 1 && accessLeaves >= 2) sources.delete(u);
  }
  const walked = ranked.filter((n) => !below.has(n.id));
  const baseSources = new Set(sources);
  const neighbourKey = (id: string) => {
    const ns = adj.get(id)!;
    return ns.length >= 2 ? [...ns].sort().join("\u0000") : "";
  };
  const sourceKeys = new Set([...baseSources].map(neighbourKey).filter((k) => k !== ""));
  const dist = new Map<string, number>();
  let deepest = 0;
  const seen = new Set<string>();
  for (const start of walked) {
    if (seen.has(start.id)) continue;
    const comp: string[] = [start.id];
    seen.add(start.id);
    for (let i = 0; i < comp.length; i++) {
      for (const m of adj.get(comp[i]!)!) {
        if (!seen.has(m)) {
          seen.add(m);
          comp.push(m);
        }
      }
    }
    const compHasEdge = comp.some((id) => edges.has(id));
    // A non-edge device that shares its uplinks with an access device is in the same rank.
    for (const id of comp) {
      const n = g.node.get(id)!;
      if (n.kind !== "device" || baseSources.has(id) || edges.has(id)) continue;
      const ns = adj.get(id)!;
      if (ns.length >= 2) {
        if (sourceKeys.has(neighbourKey(id))) sources.add(id);
      } else if (ns.length === 1) {
        const peerSources = (adj.get(ns[0]!) ?? []).filter((m) => m !== id && baseSources.has(m));
        if (peerSources.length === 0) continue;
        if (!n.router || (compHasEdge && peerSources.some((m) => g.node.get(m)!.router))) {
          sources.add(id);
        }
      }
    }
    let roots = comp.filter((id) => sources.has(id));
    if (roots.length === 0) {
      const devices = comp.filter((id) => g.node.get(id)!.kind === "device");
      const nonEdge = devices.filter((id) => !edges.has(id));
      const pool = nonEdge.length > 0 ? nonEdge : devices.length > 0 ? devices : comp;
      const min = Math.min(...pool.map((id) => adj.get(id)!.length));
      roots = pool.filter((id) => adj.get(id)!.length === min);
    }
    const queue = [...roots];
    for (const r of roots) dist.set(r, 0);
    for (let i = 0; i < queue.length; i++) {
      const id = queue[i]!;
      const d = dist.get(id)!;
      if (d > deepest) deepest = d;
      for (const m of adj.get(id)!) {
        if (!dist.has(m)) {
          dist.set(m, d + 1);
          queue.push(m);
        }
      }
    }
  }
  const rank = new Map<string, number>();
  for (const n of walked) rank.set(n.id, deepest - dist.get(n.id)!);
  let ranks = walked.length === 0 ? 0 : deepest + 1;
  for (const [h, up] of below) {
    const r = Math.max(...up.map((m) => rank.get(m)!)) + 1;
    rank.set(h, r);
    ranks = Math.max(ranks, r + 1);
  }
  return { rank, ranks };
}

/** The order of the cards of each rank: by name, then 3 sweeps by the mean place of the neighbours in the rank above or below. */
function orderRanks(g: MapGraph, rank: Map<string, number>, ranks: number): string[][] {
  const base = new Map<string, number>();
  g.nodes.forEach((n, i) => base.set(n.id, i));
  const rows: string[][] = Array.from({ length: ranks }, () => []);
  for (const n of g.nodes) {
    const r = rank.get(n.id);
    if (r !== undefined) rows[r]!.push(n.id);
  }
  const adj = new Map<string, string[]>();
  for (const p of g.pairs) {
    if (!places(p) || !rank.has(p.a) || !rank.has(p.b)) continue;
    (adj.get(p.a) ?? adj.set(p.a, []).get(p.a)!).push(p.b);
    (adj.get(p.b) ?? adj.set(p.b, []).get(p.b)!).push(p.a);
  }
  const place = new Map<string, number>();
  const setPlaces = (r: number) => {
    const row = rows[r]!;
    const n = Math.max(1, row.length - 1);
    row.forEach((id, i) => place.set(id, row.length === 1 ? 0.5 : i / n));
  };
  for (let r = 0; r < ranks; r++) setPlaces(r);
  const sweep = (r: number, from: number) => {
    const key = new Map<string, number>();
    for (const id of rows[r]!) {
      let sum = 0;
      let n = 0;
      for (const m of adj.get(id) ?? []) {
        if (rank.get(m) === from) {
          sum += place.get(m)!;
          n++;
        }
      }
      key.set(id, n === 0 ? Number.POSITIVE_INFINITY : sum / n);
    }
    rows[r]!.sort((x, y) => {
      const kx = key.get(x)!;
      const ky = key.get(y)!;
      if (kx !== ky) return kx < ky ? -1 : 1;
      return base.get(x)! - base.get(y)!;
    });
    setPlaces(r);
  };
  for (let r = 1; r < ranks; r++) sweep(r, r - 1);
  for (let r = ranks - 2; r >= 0; r--) sweep(r, r + 1);
  for (let r = 1; r < ranks; r++) sweep(r, r - 1);
  return rows;
}

/** The tier label of each rank: wan for leading outside/peer ranks, then edge, core and access. */
function tierLabels(order: string[][], g: MapGraph): string[] {
  const n = order.length;
  if (n === 0) return [];
  const isExternal = (ids: string[]) => ids.length > 0 && ids.every((id) => g.node.get(id)!.kind !== "device");
  const hasWan = isExternal(order[0]!);
  const devStart = hasWan ? 1 : 0;
  const devCount = n - devStart;
  const labels = new Array<string>(n).fill("core");
  if (hasWan) labels[0] = "wan";
  if (devCount === 1) {
    labels[devStart] = "core";
  } else if (devCount === 2) {
    labels[devStart] = "edge";
    labels[devStart + 1] = "access";
  } else if (devCount >= 3) {
    labels[devStart] = "edge";
    for (let i = devStart + 1; i < n - 1; i++) labels[i] = "core";
    labels[n - 1] = "access";
  }
  return labels;
}

/**
 * The layout of a map graph: the cards and one line for each pair of the
 * layer and of the layer physical. An underlay pair has the points of the
 * line of the physical pair of its 2 cards, and a route of its own with no
 * such pair. `hosts` holds the hypervisor devices.
 */
export function layoutMap(input: MapGraph, hosts: ReadonlySet<string> = new Set(), layer?: Layer, rowMax: number = ROW_MAX): MapLayout {
  const g = graphForLayer(input, layer);
  const { rank, ranks } = ranksOf(g, hosts, edgeDevicesOf(input));
  const order = orderRanks(g, rank, ranks);
  const cw = cardWidth(g.nodes);
  const pitch = cw + GAP_X;
  const x0 = MARGIN + BAND_LABEL;
  // The stack of each device: its endpoint cards by name, then its endpoints card.
  const stacks = new Map<string, MapNode[]>();
  for (const n of g.nodes) {
    if (!isStack(n) || n.device === null) continue;
    const owner = `d:${n.device}`;
    (stacks.get(owner) ?? stacks.set(owner, []).get(owner)!).push(n);
  }
  for (const s of stacks.values()) {
    s.sort((x, y) => (x.kind === y.kind ? natural(x.label, y.label) : x.kind === "endpoint" ? -1 : 1));
  }
  const maxRow = Math.max(1, rowMax);
  const chunkStep = (len: number) => (maxRow < ROW_MAX && len > maxRow ? Math.ceil(len / Math.ceil(len / maxRow)) : maxRow);
  const widest = Math.max(1, ...order.map((r) => Math.min(chunkStep(r.length), r.length)));
  const cards: Card[] = [];
  const card = new Map<string, Card>();
  const rowLabels: string[] = [];
  const rankLabels = tierLabels(order, g);
  const isHost = (id: string) => {
    const n = g.node.get(id)!;
    return n.kind === "device" && n.device !== null && hosts.has(n.device);
  };
  const hostRow = (ids: string[]) => ids.length > 0 && ids.every(isHost);
  // The column of each card of a row of hosts: the mean column of its
  // neighbours in the rows above, moved right past the card before it and
  // left inside the width of the map.
  const underUp = (ids: string[]): Map<string, number> => {
    const centre = Math.floor((widest - ids.length) / 2);
    const want = ids.map((id, i) => {
      const above: number[] = [];
      for (const key of g.pairsOf.get(id) ?? []) {
        const p = g.pair.get(key)!;
        if (!places(p)) continue;
        const c = card.get(p.a === id ? p.b : p.a);
        if (c !== undefined && c.node.kind === "device") above.push(c.col);
      }
      const col = above.length === 0 ? centre + i : Math.round(above.reduce((a, b) => a + b, 0) / above.length);
      return { id, col };
    });
    want.sort((x, y) => x.col - y.col);
    for (let i = 1; i < want.length; i++) want[i]!.col = Math.max(want[i]!.col, want[i - 1]!.col + 1);
    for (let i = want.length - 1; i >= 0; i--) {
      const max = i === want.length - 1 ? widest - 1 : want[i + 1]!.col - 1;
      want[i]!.col = Math.max(0, Math.min(want[i]!.col, max));
    }
    return new Map(want.map((w) => [w.id, w.col]));
  };
  let y = MARGIN;
  let row = 0;
  const deferred: Card[] = [];
  const placeStack = (owner: Card, col: number, r: number, rowIdx: number, rowY: number): number => {
    const list = stacks.get(owner.id) ?? [];
    list.forEach((n, k) => {
      const c: Card = { id: n.id, node: n, x: x0 + col * pitch, y: rowY + k * (H + STACK_GAP), w: cw, h: H, rank: r, row: rowIdx, col, stack: k };
      cards.push(c);
      card.set(n.id, c);
    });
    return list.length;
  };
  const placeDeferred = (owners: readonly Card[], usedCols: Set<number>, startNextCol: number, firstRow: number, initDeepest: number) => {
    let deepest = initDeepest;
    let nextCol = startNextCol;
    const blocked = (col: number, afterRow: number) => cards.some((c) => c.row > afterRow && c.row < firstRow && c.col === col);
    for (const owner of owners) {
      let col: number;
      if (row === firstRow && !usedCols.has(owner.col) && !blocked(owner.col, owner.row)) {
        col = owner.col;
        usedCols.add(col);
      } else {
        if (nextCol >= maxRow) {
          if (deepest > 0) {
            rowLabels[row] = "endpoints";
            y += deepest * H + (deepest - 1) * STACK_GAP + GAP_Y;
            row++;
            deepest = 0;
          }
          nextCol = 0;
        }
        col = nextCol++;
      }
      deepest = Math.max(deepest, placeStack(owner, col, owner.rank, row, y));
    }
    if (deepest > 0) {
      rowLabels[row] = "endpoints";
      y += deepest * H + (deepest - 1) * STACK_GAP + GAP_Y;
      row++;
    }
  };
  for (let r = 0; r < ranks; r++) {
    const ids = order[r]!;
    const step = chunkStep(ids.length);
    const wrappedBottom = r === ranks - 1 && ids.length > step;
    for (let start = 0; start < ids.length; start += step) {
      const chunk = ids.slice(start, start + step);
      const cols = hostRow(chunk) ? underUp(chunk) : null;
      const offset = Math.floor((widest - chunk.length) / 2);
      chunk.forEach((id, i) => {
        const col = cols?.get(id) ?? offset + i;
        const c: Card = { id, node: g.node.get(id)!, x: x0 + col * pitch, y, w: cw, h: H, rank: r, row, col, stack: 0 };
        cards.push(c);
        card.set(id, c);
      });
      rowLabels[row] = rankLabels[r] ?? "core";
      y += H + GAP_Y;
      row++;
      if (r < ranks - 1) {
        for (const id of chunk) {
          if ((stacks.get(id)?.length ?? 0) > 0) deferred.push(card.get(id)!);
        }
      } else if (wrappedBottom) {
        let deepest = 0;
        for (const id of chunk) {
          const owner = card.get(id)!;
          deepest = Math.max(deepest, placeStack(owner, owner.col, r, row, y));
        }
        if (deepest > 0) {
          rowLabels[row] = "endpoints";
          y += deepest * H + (deepest - 1) * STACK_GAP + GAP_Y;
          row++;
        }
      } else {
        const usedCols = new Set<number>();
        let deepest = 0;
        for (const id of chunk) {
          const owner = card.get(id)!;
          const n = placeStack(owner, owner.col, r, row, y);
          if (n > 0) {
            usedCols.add(owner.col);
            deepest = Math.max(deepest, n);
          }
        }
        if (deepest > 0 || deferred.length > 0) {
          placeDeferred(deferred, usedCols, widest, row, deepest);
          deferred.length = 0;
        }
      }
    }
  }
  if (deferred.length > 0) {
    placeDeferred(deferred, new Set<number>(), 0, row, 0);
  }
  // A stack card whose device is not on the map: a row of its own at the end.
  const loose = g.nodes.filter((n) => isStack(n) && !card.has(n.id));
  loose.forEach((n, i) => {
    const col = i % widest;
    if (i > 0 && col === 0) {
      rowLabels[row] = "endpoints";
      y += H + GAP_Y;
      row++;
    }
    const c: Card = { id: n.id, node: n, x: x0 + col * pitch, y, w: cw, h: H, rank: ranks, row, col, stack: 0 };
    cards.push(c);
    card.set(n.id, c);
  });
  if (loose.length > 0) {
    rowLabels[row] = "endpoints";
    y += H + GAP_Y;
    row++;
  }
  const rowBottom: number[] = [];
  const rowTop: number[] = [];
  for (const c of cards) {
    rowTop[c.row] = Math.min(rowTop[c.row] ?? c.y, c.y);
    rowBottom[c.row] = Math.max(rowBottom[c.row] ?? c.y + c.h, c.y + c.h);
  }
  const bands: TierBand[] = [];
  for (let r = 0; r < row; r++) {
    const top = rowTop[r];
    const bottom = rowBottom[r];
    const label = rowLabels[r];
    if (top === undefined || bottom === undefined || !label) continue;
    const prev = bands[bands.length - 1];
    if (prev && prev.label === label) {
      prev.h = bottom + BAND_PAD - prev.y;
    } else {
      const by = Math.max(prev ? prev.y + prev.h + SIZE.cardGap : 0, top - BAND_PAD);
      bands.push({ label, y: by, h: bottom + BAND_PAD - by });
    }
  }
  const lines = routeAll(g, card, rowTop, rowBottom, x0, pitch);
  let maxX = x0 + widest * pitch - GAP_X;
  for (const c of cards) {
    if (c.x + c.w > maxX) maxX = c.x + c.w;
  }
  for (const l of lines) {
    for (let i = 0; i < l.pts.length; i += 2) {
      if (l.pts[i]! > maxX) maxX = l.pts[i]!;
    }
  }
  const width = cards.length === 0 ? 2 * MARGIN : maxX + MARGIN;
  const height = cards.length === 0 ? 2 * MARGIN : y - GAP_Y + MARGIN;
  return { cards, card, lines, line: new Map(lines.map((l) => [l.key, l])), bands, width, height, ranks };
}

interface Plan {
  pair: Pair;
  up: Card;
  low: Card;
  /**
   * The route: a straight line between 2 cards side by side, a line into a
   * stack card beside its upper cards, a line from the right side of a card
   * down the gutter at the right of the column into the right side of a card
   * of the same column 2 or more rows lower, or a route through the channels.
   */
  kind: "side" | "stack" | "column" | "route";
}

function routeAll(g: MapGraph, card: Map<string, Card>, rowTop: number[], rowBottom: number[], x0: number, pitch: number): Line[] {
  const occupied = new Set<string>();
  for (const c of card.values()) occupied.add(`${c.row}\u0000${c.col}`);
  const hasBlocker = (col: number, fromRow: number, toRow: number) => {
    for (let r = fromRow + 1; r < toRow; r++) {
      if (occupied.has(`${r}\u0000${col}`)) return true;
    }
    return false;
  };
  const plans: Plan[] = [];
  // The underlay pairs that take the line of the physical pair of the same 2 cards.
  const riders: { pair: Pair; on: string }[] = [];
  for (const p of g.pairs) {
    const a = card.get(p.a);
    const b = card.get(p.b);
    if (!a || !b) continue;
    const on = pairKey("physical", p.a, p.b);
    if (p.layer === "underlay" && g.pair.has(on)) {
      riders.push({ pair: p, on });
      continue;
    }
    const [up, low] = a.row < b.row || (a.row === b.row && a.col <= b.col) ? [a, b] : [b, a];
    let kind: Plan["kind"] = "route";
    if (up.row === low.row && low.col - up.col === 1 && up.y === low.y) kind = "side";
    else if (low.stack > 0 && low.node.device !== null && up.id === `d:${low.node.device}`) kind = "stack";
    else if (low.stack === 0 && low.col === up.col && low.row > up.row + 1 && hasBlocker(up.col, up.row, low.row)) kind = "column";
    plans.push({ pair: p, up, low, kind });
  }
  // The ports on the top and the bottom of each card, ordered by the place of the far end.
  const slots = new Map<string, { plan: Plan; far: number }[]>();
  const topUpRow = new Map<string, number>();
  const slot = (c: Card, side: "top" | "bottom", plan: Plan, far: number) => {
    const k = `${c.id}\u0000${side}`;
    (slots.get(k) ?? slots.set(k, []).get(k)!).push({ plan, far });
  };
  for (const pl of plans) {
    if (pl.kind === "side") continue;
    if (pl.kind === "column") continue;
    slot(pl.up, "bottom", pl, pl.low.x + pl.low.w / 2);
    if (pl.kind === "route") {
      const side = pl.low.row === pl.up.row ? "bottom" : "top";
      slot(pl.low, side, pl, pl.up.x + pl.up.w / 2);
      if (side === "top") topUpRow.set(pl.pair.key, pl.up.row);
    }
  }
  const portX = new Map<string, number>();
  for (const [k, list] of slots) {
    const [id] = k.split("\u0000");
    const c = card.get(id!)!;
    list.sort((x, y) => x.far - y.far || (x.plan.pair.key < y.plan.pair.key ? -1 : 1));
    list.forEach((s, i) => portX.set(`${k}\u0000${s.plan.pair.key}`, c.x + (c.w * (i + 1)) / (list.length + 1)));
  }
  // A port on the top of a card moves by up to 4 tracks to an x that no port on the bottom of a card in the row above of another line has.
  const bottomX = new Map<string, Set<string>>();
  for (const [k, x] of portX) {
    const [id, side, key] = k.split("\u0000");
    if (side !== "bottom") continue;
    const bx = `${card.get(id!)!.row}\u0000${x}`;
    (bottomX.get(bx) ?? bottomX.set(bx, new Set()).get(bx)!).add(key!);
  }
  const topX = new Map<string, Set<string>>();
  for (const [k, x] of portX) {
    const [id, side, key] = k.split("\u0000");
    if (side !== "top") continue;
    const tx = `${card.get(id!)!.row}\u0000${x}`;
    (topX.get(tx) ?? topX.set(tx, new Set()).get(tx)!).add(key!);
  }
  for (const [k, x] of portX) {
    const [id, side, key] = k.split("\u0000");
    if (side !== "top") continue;
    const c = card.get(id!)!;
    const upRow = topUpRow.get(key!) ?? c.row - 1;
    for (let t = 0; t < 9; t++) {
      const v = x + track(t, 4);
      if (v <= c.x || v >= c.x + c.w) continue;
      const on = bottomX.get(`${c.row - 1}\u0000${v}`);
      if (on && !(on.size === 1 && on.has(key!))) continue;
      const onUp = upRow < c.row - 1 ? bottomX.get(`${upRow}\u0000${v}`) : undefined;
      if (onUp && !(onUp.size === 1 && onUp.has(key!))) continue;
      const onTop = topX.get(`${c.row}\u0000${v}`);
      if (onTop && !(onTop.size === 1 && onTop.has(key!))) continue;
      if (v !== x) {
        topX.get(`${c.row}\u0000${x}`)?.delete(key!);
        const next = `${c.row}\u0000${v}`;
        (topX.get(next) ?? topX.set(next, new Set()).get(next)!).add(key!);
        portX.set(k, v);
      }
      break;
    }
  }
  const px = (c: Card, side: "top" | "bottom", key: string) => portX.get(`${c.id}\u0000${side}\u0000${key}`)!;
  const below = (row: number) => rowBottom[row]! + GAP_Y / 2;
  const above = (row: number) => rowTop[row]! - GAP_Y / 2;
  // Each run of a line in a channel or a gutter: the indexes of its 2 coordinates in `pts`, its base and its span.
  const runs = new Map<string, { line: number; at: [number, number]; lo: number; hi: number }[]>();
  const run = (axis: "x" | "y", base: number, line: number, at: [number, number], a: number, b: number) => {
    const k = `${axis}${base}`;
    (runs.get(k) ?? runs.set(k, []).get(k)!).push({ line, at, lo: Math.min(a, b), hi: Math.max(a, b) });
  };
  const built: { pl: Plan; pts: number[]; ends: [LineEnd, LineEnd] }[] = [];
  for (const pl of plans) {
    const { up, low, pair } = pl;
    const key = pair.key;
    const i = built.length;
    let pts: number[];
    let ends: [LineEnd, LineEnd];
    if (pl.kind === "side") {
      const yy = up.y + up.h / 2;
      pts = [up.x + up.w, yy, low.x, yy];
      ends = [
        { x: up.x + up.w, y: yy, side: "right" },
        { x: low.x, y: yy, side: "left" },
      ];
    } else if (pl.kind === "stack") {
      const xa = px(up, "bottom", key);
      const ch = below(up.row);
      const xs = low.x - GAP_X / 4 - ((low.stack - 1) % Math.max(1, TRACKS_X)) * TRACK;
      const yy = low.y + low.h / 2;
      pts = [xa, up.y + up.h, xa, ch, xs, ch, xs, yy, low.x, yy];
      run("y", ch, i, [3, 5], xa, xs);
      ends = [
        { x: xa, y: up.y + up.h, side: "bottom" },
        { x: low.x, y: yy, side: "left" },
      ];
    } else if (pl.kind === "column") {
      const ya = up.y + (up.h * 3) / 4;
      const gx = up.x + up.w + GAP_X / 2;
      const yy = low.y + low.h / 2;
      pts = [up.x + up.w, ya, gx, ya, gx, yy, low.x + low.w, yy];
      run("x", gx, i, [2, 4], ya, yy);
      ends = [
        { x: up.x + up.w, y: ya, side: "right" },
        { x: low.x + low.w, y: yy, side: "right" },
      ];
    } else if (up.row === low.row) {
      const xa = px(up, "bottom", key);
      const xb = px(low, "bottom", key);
      const ch = below(up.row);
      pts = [xa, up.y + up.h, xa, ch, xb, ch, xb, low.y + low.h];
      run("y", ch, i, [3, 5], xa, xb);
      ends = [
        { x: xa, y: up.y + up.h, side: "bottom" },
        { x: xb, y: low.y + low.h, side: "bottom" },
      ];
    } else {
      const xa = px(up, "bottom", key);
      const xb = px(low, "top", key);
      const ch1 = below(up.row);
      if (low.row === up.row + 1 || (low.col === up.col && !hasBlocker(up.col, up.row, low.row))) {
        if (xa === xb) {
          pts = [xa, up.y + up.h, xb, low.y];
        } else {
          pts = [xa, up.y + up.h, xa, ch1, xb, ch1, xb, low.y];
          run("y", ch1, i, [3, 5], xa, xb);
        }
      } else {
        const ch2 = above(low.row);
        const gutter = xa < xb ? low.col : low.col + 1;
        const gx = x0 + gutter * pitch - GAP_X / 2;
        pts = [xa, up.y + up.h, xa, ch1, gx, ch1, gx, ch2, xb, ch2, xb, low.y];
        run("y", ch1, i, [3, 5], xa, gx);
        run("x", gx, i, [4, 6], ch1, ch2);
        run("y", ch2, i, [7, 9], gx, xb);
      }
      ends = [
        { x: xa, y: up.y + up.h, side: "bottom" },
        { x: xb, y: low.y, side: "top" },
      ];
    }
    built.push({ pl, pts, ends });
  }
  // The runs of one channel or gutter take the first track that is free at their start, in the order of their start, and the track that is free first when no track is free.
  for (const [k, list] of runs) {
    const n = k.startsWith("x") ? TRACKS_X : TRACKS_Y;
    const end = new Array<number>(2 * n + 1).fill(-Infinity);
    list.sort((a, b) => a.lo - b.lo || a.hi - b.hi || (built[a.line]!.pl.pair.key < built[b.line]!.pl.pair.key ? -1 : 1));
    for (const r of list) {
      let t = end.findIndex((e) => e < r.lo);
      if (t < 0) t = end.indexOf(Math.min(...end));
      end[t] = Math.max(end[t]!, r.hi);
      const pts = built[r.line]!.pts;
      for (const j of r.at) pts[j] = pts[j]! + track(t, n);
    }
  }
  const lines: Line[] = [];
  for (const b of built) {
    const pair = b.pl.pair;
    let pts = simplify(b.pts);
    let ends = b.ends;
    if (b.pl.up.id !== pair.a) {
      pts = reversePts(pts);
      ends = [ends[1], ends[0]];
    }
    lines.push({ key: pair.key, layer: pair.layer, pair, pts, ends, mid: midOf(pts) });
  }
  const byKey = new Map(lines.map((l) => [l.key, l]));
  for (const r of riders) {
    const l = byKey.get(r.on);
    if (l) lines.push({ key: r.pair.key, layer: r.pair.layer, pair: r.pair, pts: l.pts, ends: l.ends, mid: l.mid });
  }
  return lines;
}

/** The points with each repeated point and each point inside a straight run removed. */
function simplify(pts: number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < pts.length; i += 2) {
    const x = pts[i]!;
    const y = pts[i + 1]!;
    const n = out.length;
    if (n >= 2 && out[n - 2] === x && out[n - 1] === y) continue;
    if (n >= 4) {
      const x0 = out[n - 4]!;
      const y0 = out[n - 3]!;
      const x1 = out[n - 2]!;
      const y1 = out[n - 1]!;
      if ((x0 === x1 && x1 === x) || (y0 === y1 && y1 === y)) {
        out[n - 2] = x;
        out[n - 1] = y;
        continue;
      }
    }
    out.push(x, y);
  }
  return out;
}

function reversePts(pts: number[]): number[] {
  const out: number[] = [];
  for (let i = pts.length - 2; i >= 0; i -= 2) out.push(pts[i]!, pts[i + 1]!);
  return out;
}

/** The point at half the length of a line. */
export function midOf(pts: readonly number[]): { x: number; y: number; horizontal: boolean } {
  let total = 0;
  for (let i = 2; i < pts.length; i += 2) total += Math.abs(pts[i]! - pts[i - 2]!) + Math.abs(pts[i + 1]! - pts[i - 1]!);
  let left = total / 2;
  for (let i = 2; i < pts.length; i += 2) {
    const x0 = pts[i - 2]!;
    const y0 = pts[i - 1]!;
    const x1 = pts[i]!;
    const y1 = pts[i + 1]!;
    const len = Math.abs(x1 - x0) + Math.abs(y1 - y0);
    if (left <= len) {
      const t = len === 0 ? 0 : left / len;
      return { x: x0 + (x1 - x0) * t, y: y0 + (y1 - y0) * t, horizontal: y0 === y1 };
    }
    left -= len;
  }
  return { x: pts[0] ?? 0, y: pts[1] ?? 0, horizontal: true };
}
