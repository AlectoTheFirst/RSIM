// The frame of the page as data: the views of the top bar, and the time,
// the state and the options of its snapshot control.
import type { TwinRef } from "../api/client";
import type { Me } from "../api/types";
import { hasScope } from "../auth/model";
import { isSnapshot, newerRun } from "./url";

export const VIEWS = ["Trace", "Topology", "What-If", "Tables", "Coverage", "Inventory", "Settings", "Tokens"] as const;
export type View = (typeof VIEWS)[number];

/** The views of the top bar, in order. The view Tokens opens from the account menu. */
export const NAV: readonly View[] = ["Trace", "Topology", "What-If", "Tables", "Coverage", "Inventory"];

/** The capability scope required to open each view. */
export const VIEW_SCOPE: Record<View, string> = {
  Trace: "rsim.twin.query",
  Topology: "rsim.twin.topology",
  "What-If": "rsim.whatif.read",
  Tables: "rsim.twin.tables",
  Coverage: "rsim.twin.coverage",
  Inventory: "rsim.inventory.read",
  Settings: "rsim.admin",
  Tokens: "rsim.tokens.own",
};

/** The top-bar views permitted for `user` (all standard views when sign-in is off). */
export function navFor(user: Me | null): View[] {
  if (user === null) return [...NAV];
  const list = NAV.filter((v) => hasScope(user, VIEW_SCOPE[v]));
  if (hasScope(user, VIEW_SCOPE.Settings)) list.push("Settings");
  return list;
}

/** The time of a snapshot name `snapshot-YYYY-MM-DD-HHMMSS` in ms since the epoch, or null. */
export function snapshotTime(name: string | null | undefined): number | null {
  if (!isSnapshot(name)) return null;
  const m = /^snapshot-(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(\d{2})$/.exec(name)!;
  const t = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  return Number.isNaN(t) ? null : t;
}

/** A time as `YYYY-MM-DD HH:MM:SS UTC`. */
export function utcText(ms: number): string {
  return `${new Date(ms).toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

/**
 * The time of the run of a twin: the snapshot time of the twin, else the
 * time of its snapshot name, else null.
 */
export function runTime(twin: string, snapshot: unknown): number | null {
  if (typeof snapshot === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(snapshot)) {
    const t = Date.parse(snapshot);
    if (!Number.isNaN(t)) return t;
  }
  return snapshotTime(twin);
}

/**
 * The state of the run of the page: `newest` for the newest built run of
 * the store, `older` for an older run, else null.
 */
export function runState(twins: readonly TwinRef[], twin: string): "newest" | "older" | null {
  if (newerRun(twins, twin)) return "older";
  const held = twins.find((t) => t.id === "store")?.held ?? null;
  if (held !== null && (twin === held || twin === "store")) return "newest";
  return null;
}

/** True for the alias `store` and for a run of the store. */
export function ofStore(twins: readonly TwinRef[], twin: string): boolean {
  if (twin === "store" || isSnapshot(twin)) return true;
  const s = twins.find((t) => t.id === "store");
  return !!s && (s.held === twin || s.previous === twin || s.newest === twin);
}

/** An option of the snapshot control. */
export interface RunOption {
  id: string;
  /** The time of the snapshot in ms since the epoch, or null for a twin that is not a snapshot. */
  time: number | null;
  state: "newest" | "older" | null;
}

/**
 * The options of the snapshot control and the chosen option: the held
 * snapshot and the previous snapshot of the store, then each twin that is
 * not the store. The alias `store` is an option only before its first build.
 */
export function runOptions(twins: readonly TwinRef[], twin: string): { options: RunOption[]; chosen: string } {
  const options: RunOption[] = [];
  const s = twins.find((t) => t.id === "store");
  if (s) {
    if (s.held) options.push({ id: s.held, time: snapshotTime(s.held), state: "newest" });
    else options.push({ id: "store", time: null, state: null });
    if (s.previous && s.previous !== s.held) options.push({ id: s.previous, time: snapshotTime(s.previous), state: "older" });
  }
  for (const t of twins) if (t.id !== "store") options.push({ id: t.id, time: snapshotTime(t.id), state: null });
  const chosen = twin === "store" && s?.held ? s.held : twin;
  return { options, chosen };
}

/** A time as `HH:MM:SS UTC`. */
export function clockText(ms: number): string {
  return `${new Date(ms).toISOString().slice(11, 19)} UTC`;
}

/** The state of the snapshot control of the top bar. */
export type SnapshotState = "live" | "updating" | "pinned" | "older" | "reload_error" | "empty";

/**
 * The state of the snapshot control for the pinned twin `pin`, null in Live
 * mode. In Live mode: `reload_error` for a store with a reload error,
 * `updating` while a twin builds, `empty` for a store with no snapshot,
 * else `live`. For a pinned run of the store: `older` when the held
 * snapshot is newer, else `pinned`. Null with no store and for a pinned
 * twin that is not a run of the store.
 */
export function snapshotState(twins: readonly TwinRef[], pin: string | null): SnapshotState | null {
  const s = twins.find((t) => t.id === "store");
  if (!s) return null;
  if (pin !== null) {
    if (!ofStore(twins, pin)) return null;
    return newerRun(twins, pin) ? "older" : "pinned";
  }
  if (s.reload_error) return "reload_error";
  if (s.loading) return "updating";
  if (s.held == null && s.newest == null) return "empty";
  return "live";
}

/** The cause of a reload error of the store in 2 or 3 words. */
export function reloadCause(e: { snapshot: string | null }): string {
  return e.snapshot ? "build failed" : "HEAD not read";
}

/**
 * The changes of a snapshot as `<n> devices changed, <m> removed`, with
 * only the counts that are not null, or null with no count.
 */
export function changeText(changed: number | null | undefined, removed: number | null | undefined): string | null {
  const parts: string[] = [];
  if (changed != null) parts.push(`${changed} ${changed === 1 ? "device" : "devices"} changed`);
  if (removed != null) parts.push(`${removed} removed`);
  return parts.length > 0 ? parts.join(", ") : null;
}

/** The time of the last cycle of the store: the time of its newest snapshot, or null. */
export function lastCycle(twins: readonly TwinRef[]): number | null {
  return snapshotTime(twins.find((t) => t.id === "store")?.newest ?? null);
}

/** An age in whole seconds, minutes, hours or days. */
export function ageText(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s} s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.floor(h / 24)} d ago`;
}

/** The focus index of a menu after a key, or null for a key that the menu does not take. */
export function menuMove(key: string, at: number, count: number): number | null {
  if (count <= 0) return null;
  switch (key) {
    case "ArrowDown":
      return at < 0 ? 0 : (at + 1) % count;
    case "ArrowUp":
      return at < 0 ? count - 1 : (at - 1 + count) % count;
    case "Home":
      return 0;
    case "End":
      return count - 1;
    default:
      return null;
  }
}
