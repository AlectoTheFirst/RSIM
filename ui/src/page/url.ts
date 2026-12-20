// The view and the twin in the URL of the page. A URL with no view is the
// Trace view. In Live mode the URL has no twin, and the page follows the
// held snapshot of the store. A URL with a twin pins the page to that twin.
import type { TwinRef } from "../api/client";
import type { View } from "./frame";

const PARAM: Partial<Record<View, string>> = {
  Topology: "topology",
  "What-If": "whatif",
  Tables: "tables",
  Coverage: "coverage",
  Inventory: "inventory",
  Settings: "settings",
  Tokens: "tokens",
};

export function viewOf(search: string): View {
  const v = new URLSearchParams(search).get("view");
  if (v === "topology") return "Topology";
  if (v === "whatif") return "What-If";
  if (v === "tables") return "Tables";
  if (v === "coverage") return "Coverage";
  if (v === "inventory") return "Inventory";
  if (v === "settings") return "Settings";
  if (v === "tokens") return "Tokens";
  return "Trace";
}

/** The scenario name of a URL, or null. */
export function scenarioOf(search: string): string | null {
  return new URLSearchParams(search).get("scenario");
}

/** The draft name of a URL, or null. */
export function draftOf(search: string): string | null {
  return new URLSearchParams(search).get("draft");
}

/** The URL `search` with the parameter `draft` set to `draft`, or removed with null. */
export function withDraft(search: string, draft: string | null): string {
  const u = new URLSearchParams(search);
  if (draft) u.set("draft", draft);
  else u.delete("draft");
  const s = u.toString();
  return s ? `?${s}` : "";
}

/** The query id of a URL, or null. */
export function queryOf(search: string): string | null {
  return new URLSearchParams(search).get("q");
}

/** The parameters `view` and `twin` of a URL, with no `twin` for an empty twin. */
function viewParams(view: string, twin: string): URLSearchParams {
  const u = new URLSearchParams({ view });
  if (twin) u.set("twin", twin);
  return u;
}

/** The URL of the Topology view with the paths of the query `qid`. */
export function topologySearch(twin: string, qid: string, branch?: number): string {
  const u = viewParams("topology", twin);
  u.set("q", qid);
  if (branch !== undefined) u.set("branch", String(branch));
  return `?${u.toString()}`;
}

/** The URL of the Topology view focused on one device. */
export function deviceTopologySearch(twin: string, device: string): string {
  const u = viewParams("topology", twin);
  u.set("device", device);
  return `?${u.toString()}`;
}

/** The URL of the What-If view, optionally pinned to a named scenario or a draft. */
export function whatIfSearch(twin: string, scenario?: string | null, draft?: string | null): string {
  const u = new URLSearchParams({ view: "whatif" });
  if (twin) u.set("twin", twin);
  if (scenario) u.set("scenario", scenario);
  if (draft) u.set("draft", draft);
  return `?${u.toString()}`;
}

/** The URL of the Tables view on a table with optional column filters. */
export function tableSearch(twin: string, table: string, filters: Record<string, string> = {}): string {
  const u = viewParams("tables", twin);
  u.set("table", table);
  for (const [k, v] of Object.entries(filters)) if (v) u.set(`f.${k}`, v);
  return `?${u.toString()}`;
}

/** The URL of the Tables view on the table `functions` of a device. */
export function functionsSearch(twin: string, device: string): string {
  return tableSearch(twin, "functions", { device });
}

/**
 * The URL of a view of a twin, with the table of the Tables view kept, and
 * for the Trace view the query `qid` of the shown answer.
 */
export function viewSearch(view: View, twin: string, from = "", qid: string | null = null): string {
  const u = new URLSearchParams();
  const p = PARAM[view];
  if (p) u.set("view", p);
  if (twin) u.set("twin", twin);
  if (view === "Trace" && qid) u.set("q", qid);
  const table = new URLSearchParams(from).get("table");
  if (view === "Tables" && table && viewOf(from) === "Tables") u.set("table", table);
  const q = u.toString();
  return q ? `?${q}` : "";
}

/**
 * The URL after a change of the twin: the same view and table with the
 * filters, and no query, page or opened device, which belong to one twin.
 * A null `twin` gives the URL of Live mode.
 */
export function withTwin(search: string, twin: string | null): string {
  const u = new URLSearchParams(search);
  for (const k of ["q", "at", "device"]) u.delete(k);
  return withPin(`?${u.toString()}`, twin);
}

/** The twin that a URL pins. A URL with no parameter `twin` or with the alias `store` gives null, which is Live mode. */
export function pinOf(search: string): string | null {
  const t = new URLSearchParams(search).get("twin");
  return t && t !== "store" ? t : null;
}

/** The URL `search` with the parameter `twin` set to `pin`, or removed with null. */
export function withPin(search: string, pin: string | null): string {
  const u = new URLSearchParams(search);
  if (pin) u.set("twin", pin);
  else u.delete("twin");
  const s = u.toString();
  return s ? `?${s}` : "";
}

/**
 * The twin of the requests of a page: the pinned twin, else in Live mode
 * the held snapshot of the store, the alias `store` before its first
 * build, and with no store the first twin of the list.
 */
export function shownTwin(twins: readonly TwinRef[], pin: string | null): string {
  if (pin !== null) return pin;
  if (twins.some((t) => t.id === "store")) return pinnedRun(twins, "store");
  return twins[0]?.id ?? "";
}

/**
 * The reload error of a store whose newest snapshot does not build or whose
 * HEAD cannot be read: its text, and its detail as the title, or null.
 */
export function reloadMark(twins: readonly TwinRef[]): { text: string; title: string } | null {
  const store = twins.find((t) => t.id === "store");
  const e = store?.reload_error;
  if (!e) return null;
  const held = store?.held ? `, ${store.held} answers` : "";
  const what = e.snapshot ? `${e.snapshot} does not build` : "store HEAD not read";
  return { text: `${what}${held}`, title: e.detail };
}

/**
 * Whether a twin can answer: `none` while the server has no twin, `empty`
 * for the alias `store` of a store with no snapshot, else `ready`.
 */
export function twinState(twins: readonly TwinRef[] | null, twin: string): "loading" | "none" | "empty" | "ready" {
  if (twins === null) return "loading";
  if (twins.length === 0) return "none";
  if (twin !== "store") return "ready";
  const store = twins.find((t) => t.id === "store");
  return store && store.held == null && store.newest == null ? "empty" : "ready";
}

/** The label of a twin that cannot answer, with its cause as the title, or null. */
export function twinStateText(state: ReturnType<typeof twinState>): { text: string; title: string } | null {
  if (state === "none") return { text: "no store", title: "rsim-api has no --store" };
  if (state === "empty") return { text: "no snapshot", title: "empty store" };
  return null;
}

/** True for a snapshot name `snapshot-YYYY-MM-DD-HHMMSS`, which sorts by its UTC second. */
export function isSnapshot(id: string | null | undefined): id is string {
  return id != null && /^snapshot-\d{4}-\d{2}-\d{2}-\d{6}$/.test(id);
}

/**
 * The run of a twin: the newest built snapshot for the alias `store`, else
 * the twin itself.
 */
export function pinnedRun(twins: readonly TwinRef[], twin: string): string {
  if (twin !== "store") return twin;
  return twins.find((t) => t.id === "store")?.held ?? twin;
}

/** The newest built snapshot when the page shows an older run of the store, or null. */
export function newerRun(twins: readonly TwinRef[], twin: string): string | null {
  const held = twins.find((t) => t.id === "store")?.held ?? null;
  return isSnapshot(twin) && isSnapshot(held) && held > twin ? held : null;
}
