// The sign-in, access scopes and API tokens as data: the text of a refused
// request, capability checks, the state of a token and the fields of a new token.
import { ApiProblem } from "../api/client";
import type { Me, TokenInfo } from "../api/types";

export interface ScopeGroup {
  label: string;
  scopes: readonly string[];
}

/** Atomic capability scopes grouped by domain, excluding session-only `rsim.tokens.own`. */
export const TOKEN_SCOPE_GROUPS: readonly ScopeGroup[] = [
  {
    label: "Twin",
    scopes: [
      "rsim.twin.query",
      "rsim.twin.topology",
      "rsim.twin.tables",
      "rsim.twin.coverage",
      "rsim.twin.sources",
      "rsim.twin.config",
      "rsim.twin.claims",
      "rsim.twin.export",
    ],
  },
  {
    label: "What-If",
    scopes: ["rsim.whatif.read", "rsim.whatif.write"],
  },
  {
    label: "Inventory",
    scopes: ["rsim.inventory.read", "rsim.inventory.write", "rsim.inventory.collect", "rsim.inventory.pins"],
  },
  {
    label: "MCP",
    scopes: ["rsim.mcp"],
  },
  {
    label: "Admin",
    scopes: ["rsim.admin"],
  },
];

/** All 16 token-assignable scopes in canonical order. */
export const TOKEN_SCOPES: readonly string[] = TOKEN_SCOPE_GROUPS.flatMap((g) => g.scopes);

/** All 19 twin tables from `rsim-contract`. */
export const ALL_TABLES: readonly string[] = [
  "devices",
  "functions",
  "endpoints",
  "attachments",
  "edge-interfaces",
  "fib",
  "rib-guard",
  "ospf-guard",
  "coverage",
  "neighbours",
  "fabric-connections",
  "guests",
  "bgp-sessions",
  "sdwan-paths",
  "interfaces",
  "routes",
  "mac",
  "arp",
  "links",
];

/** True when sign-in is off (`user` is null) or the user holds `scope`. */
export function hasScope(user: Me | null, scope: string): boolean {
  return user === null || user.scopes.includes(scope);
}

/** True when sign-in is off or the user can read the named twin table. */
export function allowsTable(user: Me | null, table: string): boolean {
  if (user === null) return true;
  if (!user.scopes.includes("rsim.twin.tables")) return false;
  return user.tables == null || user.tables.includes(table);
}

/** The scopes of `user` that can be placed on an API token, in canonical order. */
export function selectableTokenScopes(user: Me): string[] {
  const held = new Set(user.scopes);
  return TOKEN_SCOPES.filter((s) => held.has(s));
}

/** The text of an SSO error code from the query string, or null when absent. */
export function ssoErrorText(code: string | null): string | null {
  if (!code) return null;
  switch (code) {
    case "group_not_allowed":
      return "Your account is not a member of an allowed group.";
    case "account_disabled":
      return "This account is disabled.";
    case "provider_disabled":
      return "This sign-in provider is disabled.";
    case "provider_not_found":
      return "This sign-in provider does not exist.";
    case "invalid_state":
      return "The sign-in state is invalid or has expired.";
    case "auth_failed":
      return "Single sign-on failed.";
    default:
      return code.replace(/_/g, " ");
  }
}

/** The text of a refused request: the detail of its problem. */
export function problemText(e: unknown): string {
  if (e instanceof ApiProblem) return e.detail || e.title || `status ${e.status}`;
  return String(e instanceof Error ? e.message : e);
}

/**
 * The detail of a 429 problem with the seconds that remain: the words
 * `wait <n> s` of the detail take the new count, and a detail with no such
 * words gets them at its end.
 */
export function waitDetail(detail: string, seconds: number): string {
  const wait = `wait ${seconds} s`;
  return /wait \d+ s/.test(detail) ? detail.replace(/wait \d+ s/, wait) : `${detail}, ${wait}`;
}

/** The end of the wait of a problem in ms since the epoch, or null with no wait. */
export function waitUntil(e: unknown, now: number): number | null {
  if (!(e instanceof ApiProblem) || e.status !== 429 || e.retryAfter === null) return null;
  return now + e.retryAfter * 1000;
}

/** The whole seconds from `now` to `until`, at least 0. */
export function secondsLeft(until: number, now: number): number {
  return Math.max(0, Math.ceil((until - now) / 1000));
}

export type TokenState = "active" | "revoked" | "expired";

/** The state of a token at a time in the form of the server, `YYYY-MM-DDTHH:MM:SSZ`. */
export function tokenState(t: TokenInfo, nowIso: string): TokenState {
  if (t.revoked) return "revoked";
  if (t.expires_at && t.expires_at <= nowIso) return "expired";
  return "active";
}

/** The time of the server in the form of its token times. */
export function isoSeconds(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");
}

/** A time of a token as a date and a time in UTC, or `never` for no time. */
export function timeText(t: string | null | undefined, none: string): string {
  if (!t) return none;
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/.exec(t);
  return m ? `${m[1]} ${m[2]}` : t;
}

/** The days of a new token: null for an empty field, a whole number from 1, or `invalid`. */
export function daysValue(text: string, maxDays: number | null = null): number | null | "invalid" {
  const s = text.trim();
  if (!s) return null;
  if (!/^\d+$/.test(s)) return "invalid";
  const n = Number(s);
  const cap = maxDays ?? 0xffffffff;
  return n >= 1 && n <= cap ? n : "invalid";
}

/** The scopes of a new token, in the order of the scopes of the user. */
export function chosenScopes(own: readonly string[], chosen: ReadonlySet<string>): string[] {
  return own.filter((s) => chosen.has(s));
}

/** The initials of a user name: the first letters of its first 2 parts. */
export function initials(name: string): string {
  const parts = name.split(/[._@-]+/).filter(Boolean);
  const letters = parts.length > 1 ? parts[0]![0]! + parts[1]![0]! : name.slice(0, 2);
  return letters.toUpperCase();
}
