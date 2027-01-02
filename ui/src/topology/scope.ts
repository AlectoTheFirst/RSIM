// The scope of the map and its requests: the twin, a site of the inventory,
// the paths of the query with the neighbours of their devices, or one device
// with its neighbours. The scopes of the paths and of a device add the
// neighbours of each expanded device. A scope of more than 300 devices does
// not draw.
import { ApiProblem, getSiteNames, getSiteMembers, getQuerySteps, getTopology, rowPages, tableRows, tableUnique } from "../api/client";
import { type Site, sitesByName, siteWords } from "../inventory/model";
import { type OutsideNeighbour, type TopologyOut, countsOf, isTwinDevice, natural, neighboursOf } from "./graph";
import { type MapPath, pathDevices, pathsOf } from "./paths";
import { pickerLimit } from "../page/pick";

/** The most devices of a scope that the map draws. */
export const MAX_DRAWN = 300;

/** Page whole neighbours, preserving every link to a visible peer. */
export function outsideScope(rows: readonly OutsideNeighbour[], requested: number) {
  const peers = [...new Set(rows.map(r => r.neighbour))].sort(natural);
  const total = peers.length;
  const page = Math.max(0, Math.min(requested, Math.ceil(total / MAX_DRAWN) - 1));
  const first = page * MAX_DRAWN;
  const last = Math.min(first + MAX_DRAWN, total);
  const selected = new Set(peers.slice(first, last));
  const links = total <= MAX_DRAWN ? rows : rows.filter(r => selected.has(r.neighbour));
  return { page, first, last, total, links };
}

export type Scope =
  | { kind: "twin" }
  | { kind: "site"; site: string }
  | { kind: "paths"; expand: string[] }
  | { kind: "device"; device: string; expand: string[] };

/** The layers of the topology of a scope. */
export const MAP_LAYERS = "physical,overlay,underlay";

/** The URL parameters of the scope: `device`, else `site`, and `expand`. */
export const SCOPE_PARAMS = ["device", "site", "expand"] as const;

/** The devices of `expand`, each once, by name. */
function expandOf(v: string | null): string[] {
  return [...new Set((v ?? "").split(",").filter((d) => d !== ""))].sort(natural);
}

/** The scope of a URL: the device of `device`, else the site of `site`, else the paths of the query `q`, else the twin. */
export function scopeOf(search: string): Scope {
  const u = new URLSearchParams(search);
  const expand = expandOf(u.get("expand"));
  const device = u.get("device");
  if (device) return { kind: "device", device, expand: expand.filter((d) => d !== device) };
  const site = u.get("site");
  if (site) return { kind: "site", site };
  if (u.get("q")) return { kind: "paths", expand };
  return { kind: "twin" };
}

/** The URL with the parameters of a scope; the other parameters stay. */
export function scopeSearch(search: string, scope: Scope): string {
  const u = new URLSearchParams(search);
  for (const k of SCOPE_PARAMS) u.delete(k);
  if (scope.kind === "device") u.set("device", scope.device);
  else if (scope.kind === "site") u.set("site", scope.site);
  if ((scope.kind === "device" || scope.kind === "paths") && scope.expand.length > 0) u.set("expand", [...scope.expand].sort(natural).join(","));
  const q = u.toString();
  return q ? `?${q}` : "";
}

/** The URL with no query: the scope of the paths becomes the twin, and the other scopes stay. */
export function withoutQuery(search: string): string {
  const u = new URLSearchParams(search);
  u.delete("q");
  u.delete("branch");
  if (!u.get("device")) u.delete("expand");
  const q = u.toString();
  return q ? `?${q}` : "";
}

/** The scope with the neighbours of a device added, or null for a scope that has all neighbours. */
export function expandScope(scope: Scope, device: string): Scope | null {
  if (scope.kind !== "device" && scope.kind !== "paths") return null;
  if (scope.kind === "device" && scope.device === device) return null;
  if (scope.expand.includes(device)) return null;
  return { ...scope, expand: [...scope.expand, device].sort(natural) };
}

/** The scope with the neighbours of an expanded device removed. */
export function collapseScope(scope: Scope, device: string): Scope {
  return scope.kind === "device" || scope.kind === "paths" ? { ...scope, expand: scope.expand.filter((d) => d !== device) } : scope;
}

/** The sites of the inventory devices, each once, by name. */
export function sitesOf(devices: readonly { site?: string | null }[]): string[] {
  const s = new Set<string>();
  for (const d of devices) if (d.site) s.add(d.site);
  return [...s].sort(natural);
}

/** Site labels come from current inventory, including names with no site
 * record. Keep assignments only for the site that the map requested. */
export async function mapSites(site: string | null, open: boolean, allowed: boolean, signal: AbortSignal) {
  if (!allowed || (!open && site === null)) return null;
  const page = site === null ? await getSiteNames("", 0, null, signal) : await getSiteMembers(site, signal);
  const names = "names" in page ? page.names : sitesOf(page.devices);
  const records = sitesByName("sites" in page ? page.sites : []);
  const devices = site !== null && "devices" in page ? page.devices.filter((d) => d.site === site).map((d) => ({ name: d.name, site })) : [];
  return { site, names, records, devices, total: "total" in page ? page.total : devices.length, version: page.version };
}

/** A change of inventory invalidates the entire list, including names from earlier pages. */
export async function* sitePages(q: string, signal: AbortSignal) {
  let version: string | null = null;
  let offset = 0;
  while (true) {
    const page = await getSiteNames(q.trim(), offset, version, signal);
    if (!page.version || (version !== null && page.version !== version) || (page.more && !page.names.length)) {
      throw new Error("Inventory changed. Reopen the site list.");
    }
    version = page.version;
    offset += page.names.length;
    yield { ...page, records: sitesByName(page.sites) };
    if (!page.more) return;
  }
}

const NO_RECORDS: ReadonlyMap<string, Site> = new Map();

/**
 * The sites that start with a text, with no regard to case: at most the
 * options of `pages` pages, and whether more match. A site with a record
 * in `records` also matches when its display name, its country, its
 * country code or its metro starts with the text.
 */
export function siteOptions(
  sites: readonly string[],
  text: string,
  pages: number,
  records: ReadonlyMap<string, Site> = NO_RECORDS,
): { list: string[]; more: boolean } {
  const q = text.trim().toLowerCase();
  const limit = pickerLimit(pages);
  const list: string[] = [];
  let more = false;
  for (const s of sites) {
    const record = records.get(s);
    if (!s.toLowerCase().startsWith(q) && !(record && siteWords(record).some((w) => w.startsWith(q)))) continue;
    if (list.length === limit) {
      more = true;
      break;
    }
    list.push(s);
  }
  return { list, more };
}

/** The reads of a scope from the API, one object for each twin. */
export interface ScopeApi {
  /** The number of devices of the twin. */
  deviceTotal(): Promise<number>;
  /** The twin devices named by a column of the table `devices` (`device` or `store_device`), at most `limit`, and the number of all. */
  devicesWhere(column: "device" | "store_device", values: readonly string[], limit: number): Promise<{ devices: string[]; total: number }>;
  topology(params: Record<string, string>): Promise<TopologyOut>;
  /** One induced graph including links between neighbours of different centres. */
  neighbourhood?(centres: readonly string[]): Promise<TopologyOut>;
  /** The endpoints of each device: the counts of the table `attachments` by device. */
  endpointCounts(devices: readonly string[]): Promise<Map<string, number>>;
  /** The rows of the table `neighbours` of the devices. */
  outside(devices: readonly string[]): Promise<OutsideNeighbour[]>;
  /** The paths of a query answer. */
  paths(qid: string): Promise<MapPath[]>;
}

/** The reads of a scope through the client of the API. */
export function scopeApi(twin: string, signal?: AbortSignal, physical = false): ScopeApi {
  return {
    async deviceTotal() {
      return (await tableRows(twin, "devices", { columns: "device", limit: "1" }, signal)).total;
    },
    async devicesWhere(column, values, limit) {
      const out = await tableRows(twin, "devices", { [column]: values.join(","), columns: "device", limit: String(limit) }, signal);
      if (twin !== "store" && out.twin.id !== twin) throw new ApiProblem(410, "snapshot_replaced", "The devices belong to another snapshot.");
      const i = out.columns.indexOf("device");
      return { devices: out.rows.map((r) => r[i]).filter((d): d is string => typeof d === "string"), total: out.total };
    },
    topology: (params) => getTopology(twin, physical ? { ...params, layer: "physical" } : params, signal),
    neighbourhood(centres) {
      const params = new URLSearchParams({ layer: physical ? "physical" : MAP_LAYERS, hops: "1" });
      for (const centre of centres) params.append("around", centre);
      return getTopology(twin, params, signal);
    },
    async endpointCounts(devices) {
      if (devices.length === 0) return new Map();
      const out = await tableUnique(twin, "attachments", { columns: "device", device: devices.join(",") }, signal);
      if (twin !== "store" && out.twin.id !== twin) throw new ApiProblem(410, "snapshot_replaced", "The endpoints belong to another snapshot.");
      return countsOf(out.columns, out.rows);
    },
    async outside(devices) {
      if (devices.length === 0) return [];
      const links: OutsideNeighbour[] = [];
      const filter = { device: devices.join(","), columns: "device,port,neighbour,remote_port", limit: "1000" };
      for await (const { page, restart } of rowPages(twin, "neighbours", filter, signal)) {
        if (restart) links.length = 0;
        links.push(...neighboursOf(page.columns, page.rows));
      }
      return links;
    },
    async paths(qid) {
      return pathsOf(await getQuerySteps(twin, qid));
    },
  };
}

/** The devices of a topology answer, with no tunnel peer. */
function deviceNames(t: TopologyOut): string[] {
  return t.nodes.filter(isTwinDevice).map((n) => n.device ?? n.id);
}

export type ScopeResult =
  | {
      state: "draw";
      topology: TopologyOut;
      /** The devices of the scope. */
      devices: string[];
      /** For the scope `paths`: whether the neighbours of the path devices are on the map; false when they make more than 300 devices. */
      neighbours: boolean;
    }
  /** More than 300 devices: the map asks for a device. The count is null when the API does not give it. */
  | { state: "too-many"; count: number | null }
  /** No device: a site with no device of the twin, or a query with no device on its paths. */
  | { state: "none" };

/** The number of devices of a refused view of more than the largest number of nodes of one response. */
export function tooManyNodes(e: unknown): number | null | undefined {
  if (!(e instanceof ApiProblem) || e.status !== 422 || e.code !== "invalid_filter") return undefined;
  if (e.nodeCount !== undefined && Number.isSafeInteger(e.nodeCount) && e.nodeCount >= 0) return e.nodeCount;
  const m = /the view has (\d+) nodes/.exec(e.detail);
  return m ? Number(m[1]) : /more than \d+/.test(e.detail) ? null : undefined;
}

/** The parallel reads of the neighbours of the path devices. */
const PARALLEL = 4;

/**
 * Adds the devices of `around` with 1 hop of each device to `all`,
 * `PARALLEL` reads at a time. The result is true, or the number of devices
 * of a refused read or of `all` when it has more than 300; null when the
 * API does not give the number.
 */
async function addNeighbours(api: ScopeApi, devices: readonly string[], all: Set<string>): Promise<true | number | null> {
  for (let i = 0; i < devices.length; i += PARALLEL) {
    const batch = devices.slice(i, i + PARALLEL);
    const views = await Promise.all(
      batch.map((d) =>
        api.topology({ around: d, hops: "1", layer: "physical" }).catch((e: unknown) => {
          const n = tooManyNodes(e);
          if (n === undefined) throw e;
          return { refused: n };
        }),
      ),
    );
    for (const v of views) {
      if ("refused" in v) return v.refused;
      for (const n of v.nodes) if (isTwinDevice(n)) all.add(n.device ?? n.id);
    }
    if (all.size > MAX_DRAWN) return all.size;
  }
  return true;
}

/**
 * Reads a scope: the number of its devices with no read of the whole
 * topology, then the topology of those devices when there are at most 300.
 * `inventory` gives the site of each device of the store; `paths` gives the
 * paths of the query for the scope `paths`.
 */
export async function resolveScope(
  scope: Scope,
  api: ScopeApi,
  inventory: readonly { name: string; site?: string | null }[] | null,
  paths: readonly MapPath[] | null,
  canReadDevices = true,
  siteTotal?: number,
): Promise<ScopeResult> {
  const byList = async (devices: string[]): Promise<ScopeResult> => {
    if (devices.length === 0) return { state: "none" };
    if (devices.length > MAX_DRAWN) return { state: "too-many", count: devices.length };
    const topology = await api.topology({ device: devices.join(","), layer: MAP_LAYERS });
    return { state: "draw", topology, devices: deviceNames(topology), neighbours: true };
  };
  const neighbourhood = async (own: string[], expand: string[]): Promise<ScopeResult> => {
    const centres = [...new Set([...own, ...expand])];
    if (centres.length > MAX_DRAWN) return { state: "too-many", count: centres.length };
    if (api.neighbourhood) {
      try {
        const topology = await api.neighbourhood(centres);
        const devices = deviceNames(topology);
        if (devices.length > MAX_DRAWN) return { state: "too-many", count: devices.length };
        // A server that reads a single centre can return an incomplete graph.
        const present = new Set(devices);
        if (centres.every((d) => present.has(d))) return { state: "draw", topology, devices, neighbours: true };
      } catch (e) {
        const count = tooManyNodes(e);
        if (count !== undefined) return { state: "too-many", count };
        // A proxy can reject a long URL with one parameter per device.
        if (!(e instanceof ApiProblem && e.status === 414)) throw e;
      }
    }
    const all = new Set(own);
    const fits = await addNeighbours(api, centres, all);
    return fits === true ? byList([...all].sort(natural)) : { state: "too-many", count: fits };
  };
  switch (scope.kind) {
    case "twin": {
      if (canReadDevices) {
        const total = await api.deviceTotal().catch((e) => {
          if (e instanceof ApiProblem && (e.status === 401 || e.status === 410)) throw e;
          return null;
        });
        if (total !== null && total > MAX_DRAWN) return { state: "too-many", count: total };
      }
      try {
        const topology = await api.topology({ layer: MAP_LAYERS });
        const devices = deviceNames(topology);
        if (!devices.length) return { state: "none" };
        if (devices.length > MAX_DRAWN) return { state: "too-many", count: devices.length };
        return { state: "draw", topology, devices, neighbours: true };
      } catch (e) {
        const count = tooManyNodes(e);
        if (count !== undefined) return { state: "too-many", count };
        throw e;
      }
    }
    case "site": {
      if (siteTotal !== undefined && siteTotal > MAX_DRAWN) return { state: "too-many", count: siteTotal };
      const names = (inventory ?? []).filter((d) => d.site === scope.site).map((d) => d.name);
      if (names.length === 0) return { state: "none" };
      if (names.length > MAX_DRAWN) return { state: "too-many", count: names.length };
      const [own, behind] = await Promise.all([
        api.devicesWhere("device", names, MAX_DRAWN + 1),
        api.devicesWhere("store_device", names, MAX_DRAWN + 1),
      ]);
      const all = new Set([...own.devices, ...behind.devices]);
      if (behind.total > MAX_DRAWN || all.size > MAX_DRAWN) return { state: "too-many", count: Math.max(behind.total, all.size) };
      return byList([...all].sort(natural));
    }
    case "device":
      return neighbourhood([scope.device], scope.expand);
    case "paths": {
      const own = pathDevices(paths ?? []);
      if (own.length === 0) return { state: "none" };
      if (own.length > MAX_DRAWN) return { state: "too-many", count: own.length };
      const view = await neighbourhood(own, scope.expand);
      if (view.state !== "too-many") return view;
      const r = await byList(own);
      return r.state === "draw" ? { ...r, neighbours: false } : r;
    }
  }
}

/** Reads one optional source and preserves why its data is absent. */
export async function enrichment<T>(name: string, allowed: boolean, read: () => Promise<T>, fallback: T) {
  if (!allowed) return { value: fallback, gap: name + " access denied" };
  try {
    return { value: await read(), gap: null };
  } catch (e) {
    if (e instanceof ApiProblem && (e.status === 401 || e.status === 410)) throw e;
    if (e instanceof Error && e.name === "AbortError") throw e;
    return { value: fallback, gap: name + " unavailable. " + (e instanceof Error ? e.message : String(e)) };
  }
}

/** Enrich only the devices of the physical scope on its served snapshot. */
export async function routingLayers(topology: TopologyOut, devices: readonly string[], signal: AbortSignal): Promise<TopologyOut> {
  if (!devices.length) return topology;
  const extra = await getTopology(topology.twin.id, { device: devices.join(","), layer: "overlay,underlay" }, signal);
  if (extra.twin.id !== topology.twin.id) throw new ApiProblem(410, "snapshot_replaced", "The routing layers belong to another snapshot.");
  return {
    ...topology,
    layers: [...topology.layers, ...extra.layers],
    nodes: [...topology.nodes, ...extra.nodes.filter((n) => !isTwinDevice(n))],
    edges: [...topology.edges, ...extra.edges],
    underlay: extra.underlay,
  };
}
