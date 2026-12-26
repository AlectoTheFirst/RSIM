// All user data lives in one disposable generation. A response can be used
// only after its complete body and the current context have both been checked.
import type { Me } from "./types";
import { clearNotes } from "../page/notes";
import type { Call } from "./installed";

type Endpoint = "/v1/operations" | "/v1/auth/access" | "/v1/auth/logout" | "/v1/auth/setup" | "/v1/auth/federation/start";
export type Json = Record<string, unknown>;
export class ApiProblem extends Error {
  constructor(readonly status: number, readonly code: string, readonly detail: string,
              readonly title = detail, readonly retryAfter: number | null = null) { super(detail); }
}

let generation = 0;
let cancel = new AbortController();
let context: string | null = null;
let subject: string | null = null;
let rights: string | null = null;
export function currentSubject() { return subject; }
let operations: Set<string> | null = null;
let unauthorized: (() => void) | null = null;
const memory = new Map<string, unknown>();
let reports = new WeakMap<object,Call>();
export async function exportReport(report:object) {
  const request = reports.get(report);
  if (!request) return unavailable();
  const args = { ...request.arguments, transfer: { destination:"terminal", retention_seconds:0, purpose:"Review current analysis" } };
  return (await invoke({...request,arguments:args})).json();
}

export function onUnauthorized(fn: (() => void) | null) { unauthorized = fn; }
export function stamp() { return generation; }
export function signal() { return cancel.signal; }
export function current(id: number) {
  if (id !== generation) throw new DOMException("Session changed", "AbortError");
}
export function keep(key: string, value: unknown) {
  if (value == null) memory.delete(key);
  else if (subject) memory.set(key, value);
}
export function recall<T>(key: string): T | undefined { return memory.get(key) as T | undefined; }
export function clearSession() {
  generation++;
  const previous = cancel;
  cancel = new AbortController();
  context = subject = operations = null;
  memory.clear();
  clearNotes();
  rights = null;
  reports = new WeakMap();
  previous.abort();
}
export function invalidate() {
  clearSession();
  unauthorized?.();
}
export function unavailable(): never {
  throw new ApiProblem(403, "unavailable", "Access unavailable.");
}
function expired(): never {
  invalidate();
  return unavailable();
}
function failure(status: number, wait: string | null) {
  const detail = status === 429 ? "Please pause before trying again."
    : status === 401 || status === 403 ? "Access unavailable."
    : "Request unavailable. Check the current state before resubmitting.";
  return new ApiProblem(status, "unavailable", detail, detail,
    wait && /^\d{1,5}$/.test(wait) ? Number(wait) : null);
}

// Only the session establishment and revalidation reads can start unbound.
export async function exchange(path: Endpoint, body?: unknown, establishing = false) {
  const id = generation;
  const data = path === "/v1/operations";
  if (data && !establishing && (!context || !subject)) return unavailable();
  const headers: Record<string, string> = { accept: "application/json" };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (data && context) headers["X-Rsim-Context"] = context;
  let r: Response;
  let bytes: ArrayBuffer;
  try {
    r = await fetch(path, {
      method: "POST", mode: "same-origin", credentials: "same-origin", headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "error", cache: "no-store", referrerPolicy: "no-referrer", signal: signal(),
    });
  } catch {
    current(id);
    throw failure(503, null);
  }
  current(id);
  // An old request is cancelled above. A refusal of the current request
  // clears the session and still reports its safe HTTP error to the caller.
  if (!r.ok) {
    if (data && !establishing && [401, 403].includes(r.status)) invalidate();
    throw failure(r.status, r.headers.get("retry-after"));
  }
  if (r.redirected || r.headers.get("cache-control") !== "no-store" ||
      (r.status !== 204 && r.headers.get("content-type") !== "application/json")) return expired();
  try {
    bytes = await r.arrayBuffer();
  } catch {
    current(id);
    throw failure(503, null);
  }
  current(id);
  if (data) {
    const next = r.headers.get("x-rsim-context");
    if (r.status !== 200 || !next || !/^[a-f0-9]{32}$/.test(next) || (context && next !== context)) return expired();
    context = next;
  }
  // Response.json also checks the generation at consumption time.
  const reply = new Response(r.status === 204 ? null : bytes, { status: r.status, headers: r.headers });
  const parse = reply.json.bind(reply);
  reply.json = async () => {
    current(id);
    const value: unknown = await parse();
    current(id);
    if (data && value && typeof value === "object" && body && ["getImpact","blastRadius","sweepLinks"].includes((body as Call).operation)) {
      reports.set(value,body as Call);
    }
    return value;
  };
  return reply;
}

export async function invoke(call: Call): Promise<Response> {
  if (!operations?.has(call.operation)) return unavailable();
  return exchange("/v1/operations", call);
}

export async function identify(refresh = false): Promise<Me> {
  const id = generation;
  const prior = subject;
  if (refresh) context = null;
  for (let attempt = 0; ; attempt++) {
    current(id);
    try {
      const me = await (await exchange("/v1/operations", { operation: "getMe" }, true)).json();
      current(id);
      if (me?.session !== true || !/^[a-f0-9]{32}$/.test(me.subject) || !Array.isArray(me.scopes) ||
          !Array.isArray(me.tiers) || !("tables" in me) || (me.tables !== null && !Array.isArray(me.tables)) ||
          (prior && prior !== me.subject)) return expired();
      const grants = await (await exchange("/v1/operations", { operation: "capabilities" }, true)).json();
      current(id);
      if (grants?.session !== true || !Array.isArray(grants.operations) ||
          !grants.operations.every((item: unknown) => typeof item === "string")) return expired();
      const effective = JSON.stringify([me.subject,me.tiers,me.scopes,me.tables,grants.operations]);
      if (rights !== null && rights !== effective) return expired();
      rights = effective;
      subject = me.subject;
      operations = new Set(grants.operations);
      return me as Me;
    } catch (error) {
      current(id);
      // The authority retires the prior reader after an identity commit.
      // Retry only discovery reads while the signed replacement is installed.
      if (!refresh || !(error instanceof ApiProblem) || error.status !== 503 || attempt >= 6) throw error;
      await new Promise(resolve => setTimeout(resolve, Math.min(125 * (2 ** attempt), 1500)));
    }
  }
}

export function forgetLegacy() {
  // Clear values left behind by a pre-upgrade tab without ever decoding them.
  try {
    sessionStorage.removeItem("rsim.recent.v1");
    sessionStorage.removeItem("rsim.whatif.draft");
  } catch { /* Storage is disabled. */ }
}

export function enterPage() {
  const key = window.location.hash.slice(1);
  window.history.replaceState(null, "", "/");
  forgetLegacy();
  return /^q=[A-Za-z0-9_-]{32}$/.test(key) ? "?" + key : "";
}
export function activeSearch() { return recall<string>("view") ?? ""; }
export function rememberSearch(search: string) {
  keep("view", search);
  window.history.replaceState(null, "", "/");
}
