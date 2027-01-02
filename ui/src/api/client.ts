// The calls of the UI to the REST API of rsim-api, on the origin of the page.
import type { Collection, Credential, CredentialPut, Device, Group, IgnoredDevice, Inventory, JumpHost, ResolvedDevice, Route, SecretKeyOut, SshPin, Vendors } from "../inventory/model";
import type {
  AccessTier,
  AdminTokenInfo,
  AuthEventPage,
  AuthSettings,
  ConfigSection,
  ConfigText,
  GithubSource,
  GithubSourcePut,
  GroupMapping,
  GroupMappingIn,
  Me,
  NewToken,
  PathAnswer,
  SetAnswer,
  SetupState,
  SourceText,
  Span,
  SsoProvider,
  SsoProviderPut,
  TableOut,
  TablesOut,
  TierIn,
  TokenIn,
  TokenInfo,
  Twin,
  UniqueOut,
  User,
  UserIn,
} from "./types";
import type { components } from "./schema";
import { type CompactTrace, expandTrace } from "./compact";

type TopologyOut = components["schemas"]["TopologyOut"];
type PathBrief = components["schemas"]["PathBriefOut"];
type SetBrief = components["schemas"]["SetBriefOut"];
type ScenariosOut = components["schemas"]["ScenariosOut"];
type ScenarioOut = components["schemas"]["ScenarioOut"];
type ScenarioIn = components["schemas"]["ScenarioIn"];
type LayerIn = components["schemas"]["LayerIn"];
type LayerChange = components["schemas"]["LayerChange"];
type ScenarioPatchIn = components["schemas"]["ScenarioPatchIn"];
type RevertIn = components["schemas"]["RevertIn"];
type CloneIn = components["schemas"]["CloneIn"];
type ScenarioSpec = components["schemas"]["ScenarioSpec"];
type ScenarioImportIn = components["schemas"]["ScenarioImportIn"];
type DraftIn = components["schemas"]["DraftIn"];
type SuitesOut = components["schemas"]["SuitesOut"];
type ImpactOut = components["schemas"]["ImpactOut"];
type QueryDiffOut = components["schemas"]["QueryDiffOut"];
type TableDiffOut = components["schemas"]["TableDiffOut"];
type BlastRadiusOut = components["schemas"]["BlastRadiusOut"];
type SweepOut = components["schemas"]["SweepOut"];

/** A refused request: the problem object of RFC 9457. */
export class ApiProblem extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly detail: string,
    /** The title of the problem: a fixed text for each code. */
    readonly title: string = detail,
    /** The seconds of the `Retry-After` header, or null with none. */
    readonly retryAfter: number | null = null,
    readonly nodeCount?: number,
  ) {
    super(detail);
  }
}

/** The error shown when opening or running a query. */
export function queryProblem(e: unknown, qid?: string): string {
  if (!(e instanceof ApiProblem)) return String(e);
  if (e.code === "no_such_query" && qid && /^h[0-9a-fA-F]{32}$/.test(qid)) {
    return "This query link has expired. Enter the query again.";
  }
  return e.detail;
}

/** The seconds of a `Retry-After` header, or null for no header or a date. */
export function retryAfterSeconds(header: string | null): number | null {
  if (header === null || !/^\s*\d+\s*$/.test(header)) return null;
  return Number(header);
}

/**
 * The problem of a refused request. An answer with no JSON problem has the
 * reason phrase of its status as the detail, and `HTTP <status>` with no
 * reason phrase.
 */
async function problem(r: Response): Promise<ApiProblem> {
  const wait = retryAfterSeconds(r.headers.get("retry-after"));
  const reason = r.statusText || `HTTP ${r.status}`;
  try {
    const p = (await r.json()) as { code?: string; detail?: string; title?: string; node_count?: number };
    const detail = p.detail ?? p.title ?? reason;
    return new ApiProblem(r.status, p.code ?? "", detail, p.title ?? detail, wait, p.node_count);
  } catch {
    return new ApiProblem(r.status, "", reason, reason, wait);
  }
}

/** The handler of a 401 answer: the page goes back to the sign-in. */
let unauthorized: (() => void) | null = null;

/** Sets the handler of a 401 answer of a request, or removes it with null. */
export function onUnauthorized(handler: (() => void) | null): void {
  unauthorized = handler;
}

/** The handler of a snapshot that a newer snapshot replaced. */
let replacedRun: ((twin: string) => void) | null = null;

/**
 * Sets the handler of a request whose snapshot a newer snapshot replaced
 * (`snapshot_replaced`), or removes it with null.
 */
export function onReplaced(handler: ((twin: string) => void) | null): void {
  replacedRun = handler;
}

const SNAPSHOT_RE = /^snapshot-\d{4}-\d{2}-\d{2}-\d{6}$/;
const REPLACED_RE = /\b(snapshot-\d{4}-\d{2}-\d{2}-\d{6})\b/;

/**
 * The path of a request on the alias `store` in place of a replaced
 * snapshot, or null for a path that must stay on its snapshot: a trace step
 * and source lines belong to the answer of that snapshot. When `replaced` is
 * given, only that snapshot ID is rewritten in the path twin or `against`.
 */
export function onNewestRun(path: string, replaced?: string): string | null {
  const m = /^\/v1\/twins\/([^/?]+)(\/.*)?$/.exec(path);
  if (!m) return null;
  const twin = m[1]!;
  // A scenario revision and its comparison base belong to the same snapshot.
  if (twin.includes("~")) return null;
  let rest = m[2] ?? "";
  if (/\/(steps|sources)(\/|\?|$)/.test(rest)) return null;
  const match = (id: string) => (replaced ? id === replaced : SNAPSHOT_RE.test(id));
  let nextTwin = twin;
  let changed = false;
  if (match(twin)) {
    nextTwin = "store";
    changed = true;
  }
  const q = rest.indexOf("?");
  if (q >= 0) {
    const params = new URLSearchParams(rest.slice(q + 1));
    const against = params.get("against");
    if (against && match(against)) {
      params.set("against", "store");
      rest = `${rest.slice(0, q)}?${params.toString()}`;
      changed = true;
    }
  }
  return changed ? `/v1/twins/${nextTwin}${rest}` : null;
}

/** The number of times that `send` sends a request again after a 503 `too_many_queries`. */
export const BUSY_RETRIES = 3;

/**
 * The wait in ms before retry `attempt` (0 for the first) of a busy server:
 * the seconds of `Retry-After`, else 250 ms doubled for each attempt, plus
 * up to 250 ms at random so that parallel requests do not come back at once.
 */
export function busyWait(attempt: number, retryAfter: number | null, random: number = Math.random()): number {
  const base = retryAfter !== null ? retryAfter * 1000 : 250 * 2 ** attempt;
  return base + Math.floor(random * 250);
}

/**
 * Sends a request on the origin of the page with the session cookie. A
 * refused request throws its problem; a 401 also calls the handler of
 * `onUnauthorized`, except with `expect401`, where a 401 is an answer. A
 * 503 `too_many_queries` is sent again up to `BUSY_RETRIES` times after
 * `busyWait`; the server refuses it before its handler runs, so a retry of
 * a write is safe. A replaced snapshot calls the handler of `onReplaced`,
 * and only the snapshot metadata request follows the live alias. A view
 * that combines multiple reads owns the retry for the whole operation.
 */
async function send(path: string, init: RequestInit = {}, expect401 = false): Promise<Response> {
  let r = await fetch(path, { credentials: "same-origin", ...init });
  let p: ApiProblem | null = null;
  for (let attempt = 0; !r.ok && r.status === 503; attempt += 1) {
    p = await problem(r);
    if (p.code !== "too_many_queries" || attempt === BUSY_RETRIES) break;
    await new Promise((done) => setTimeout(done, busyWait(attempt, p!.retryAfter)));
    r = await fetch(path, { credentials: "same-origin", ...init });
    p = null;
  }
  init.signal?.throwIfAborted();
  if (r.ok) return r;
  if (r.status === 401 && !expect401) unauthorized?.();
  p ??= await problem(r);
  init.signal?.throwIfAborted();
  if (p.code !== "snapshot_replaced") throw p;
  const requested = /^\/v1\/twins\/([^/?]+)/.exec(path)?.[1] ?? "";
  const replaced = REPLACED_RE.exec(p.detail)?.[1];
  const against = new URLSearchParams(path.split("?")[1]).get("against");
  replacedRun?.(!requested.includes("~") && against === replaced ? against : requested);
  if (path !== `/v1/twins/${requested}`) throw p;
  const again = onNewestRun(path, replaced) ?? onNewestRun(path);
  if (again === null) throw p;
  return send(again, init, expect401);
}

const JSON_HEADERS = { "content-type": "application/json", accept: "application/json" };

async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const r = await send(path, { headers: { accept: "application/json" }, signal });
  const result = await r.json();
  signal?.throwIfAborted();
  return result as T;
}

/** Sends a JSON body and reads the JSON answer. */
async function sendJson<T>(method: string, path: string, body: unknown, expect401 = false): Promise<T> {
  const r = await send(path, { method, headers: JSON_HEADERS, body: JSON.stringify(body) }, expect401);
  return (await r.json()) as T;
}

/** Whether the server has sign-in, and whether its setup can make the first admin. */
export async function getSetup(): Promise<SetupState> {
  return getJson("/v1/auth/setup");
}

/** Makes the first admin and signs it in. */
export async function setUp(name: string, password: string): Promise<Me> {
  return sendJson("POST", "/v1/auth/setup", { name, password }, true);
}

/** Signs in and sets the session cookie. */
export async function signIn(name: string, password: string): Promise<Me> {
  return sendJson("POST", "/v1/auth/login", { name, password }, true);
}

/** Ends the session of the cookie. */
export async function signOut(): Promise<void> {
  await send("/v1/auth/logout", { method: "POST", headers: { accept: "application/json" } }, true);
}

/** The user of the session; a 401 throws its problem with no call of the handler. */
export async function getMe(): Promise<Me> {
  const r = await send("/v1/auth/me", { headers: { accept: "application/json" } }, true);
  return (await r.json()) as Me;
}

/** The API tokens of the user of the session. */
export async function listTokens(): Promise<TokenInfo[]> {
  const body = await getJson<{ tokens: TokenInfo[] }>("/v1/auth/tokens");
  return body.tokens;
}

/** Makes an API token; the answer holds its text one time only. */
export async function createToken(body: TokenIn): Promise<NewToken> {
  return sendJson("POST", "/v1/auth/tokens", body);
}

/** Revokes an API token of the user of the session. */
export async function revokeToken(id: number): Promise<void> {
  await send(`/v1/auth/tokens/${id}`, { method: "DELETE", headers: { accept: "application/json" } });
}

// Admin API

export async function listUsers(): Promise<User[]> {
  const body = await getJson<{ users: User[] }>("/v1/admin/users");
  return body.users;
}

export async function putUser(name: string, body: UserIn): Promise<User> {
  return sendJson("PUT", `/v1/admin/users/${encodeURIComponent(name)}`, body);
}

export async function deleteUser(name: string): Promise<void> {
  await send(`/v1/admin/users/${encodeURIComponent(name)}`, { method: "DELETE", headers: { accept: "application/json" } });
}

export async function listTiers(): Promise<AccessTier[]> {
  const body = await getJson<{ tiers: AccessTier[] }>("/v1/admin/tiers");
  return body.tiers;
}

export async function putTier(name: string, body: TierIn): Promise<AccessTier> {
  return sendJson("PUT", `/v1/admin/tiers/${encodeURIComponent(name)}`, body);
}

export async function deleteTier(name: string): Promise<void> {
  await send(`/v1/admin/tiers/${encodeURIComponent(name)}`, { method: "DELETE", headers: { accept: "application/json" } });
}

export async function listSsoProviders(): Promise<SsoProvider[]> {
  const body = await getJson<{ providers: SsoProvider[] }>("/v1/admin/sso/providers");
  return body.providers;
}

export async function putSsoProvider(slug: string, body: SsoProviderPut): Promise<SsoProvider> {
  return sendJson("PUT", `/v1/admin/sso/providers/${encodeURIComponent(slug)}`, body);
}

export async function deleteSsoProvider(slug: string): Promise<void> {
  await send(`/v1/admin/sso/providers/${encodeURIComponent(slug)}`, { method: "DELETE", headers: { accept: "application/json" } });
}

export async function listGroupMappings(): Promise<GroupMapping[]> {
  const body = await getJson<{ mappings: GroupMapping[] }>("/v1/admin/groups");
  return body.mappings;
}

export async function createGroupMapping(body: GroupMappingIn): Promise<GroupMapping> {
  return sendJson("POST", "/v1/admin/groups", body);
}

export async function putGroupMapping(id: number, body: GroupMappingIn): Promise<GroupMapping> {
  return sendJson("PUT", `/v1/admin/groups/${id}`, body);
}

export async function deleteGroupMapping(id: number): Promise<void> {
  await send(`/v1/admin/groups/${id}`, { method: "DELETE", headers: { accept: "application/json" } });
}

export async function listAdminTokens(): Promise<AdminTokenInfo[]> {
  const body = await getJson<{ tokens: AdminTokenInfo[] }>("/v1/admin/tokens");
  return body.tokens;
}

export async function revokeAdminToken(id: number): Promise<void> {
  await send(`/v1/admin/tokens/${id}`, { method: "DELETE", headers: { accept: "application/json" } });
}

export async function getAuthSettings(): Promise<AuthSettings> {
  return getJson("/v1/admin/settings");
}

export async function putAuthSettings(body: AuthSettings): Promise<AuthSettings> {
  return sendJson("PUT", "/v1/admin/settings", body);
}

export async function listAuthEvents(before?: number | null, limit = 100): Promise<AuthEventPage> {
  const q = new URLSearchParams({ limit: String(limit) });
  if (before != null) q.set("before", String(before));
  return getJson(`/v1/admin/events?${q.toString()}`);
}

export interface TwinRef {
  id: string;
  href: string;
  /** For the alias `store`: the newest built snapshot, or null before the first build. */
  held?: string | null;
  /** For the alias `store`: the number of devices that the held snapshot changed, or null when not known. */
  changed_devices?: number | null;
  /** For the alias `store`: the number of devices that the held snapshot removed, or null with no held snapshot. */
  removed_devices?: number | null;
  /** For the alias `store`: the newest snapshot of the store, or null when not known. */
  newest?: string | null;
  /** For the alias `store`: the snapshot before the held snapshot that the server keeps, or null. */
  previous?: string | null;
  /** For the alias `store`: the snapshot whose twin builds now in the background, or null. */
  loading?: string | null;
  /**
   * For the alias `store`: the newest snapshot that does not build, or the
   * HEAD of the store that cannot be read with the snapshot null; else null.
   */
  reload_error?: { snapshot: string | null; detail: string } | null;
}

export async function listTwins(): Promise<TwinRef[]> {
  const body = await getJson<{ twins: TwinRef[] }>("/v1/twins");
  return body.twins;
}

export async function getTwin(id: string): Promise<{ twin: Twin; topology: string }> {
  return getJson(`/v1/twins/${encodeURIComponent(id)}`);
}

/**
 * Makes the query resource of a query. The server answers 303 and the
 * browser follows it, so the URL of the response names the query.
 */
export async function createQuery(
  twin: string,
  body: Record<string, unknown>,
  down: readonly string[] = [],
): Promise<{ twin: string; qid: string }> {
  const { twin: resolved, qid } = await postQuery(twin, body, down, new URLSearchParams());
  return { twin: resolved, qid };
}

async function postQuery(twin: string, body: Record<string, unknown>, down: readonly string[], q: URLSearchParams) {
  for (const d of down) q.append("down", d);
  const qs = q.toString();
  const r = await send(`/v1/twins/${encodeURIComponent(twin)}/queries${qs ? `?${qs}` : ""}`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(body),
  });
  const url = new URL(r.url);
  const m = /^\/v1\/twins\/([^/]+)\/queries\/([^/]+)$/.exec(url.pathname);
  if (!m) throw new ApiProblem(r.status, "", `no query resource: ${r.url}`);
  return { twin: decodeURIComponent(m[1]!), qid: decodeURIComponent(m[2]!), response: r, url };
}

/** The engine time of a response, from its `Server-Timing` header. */
export interface ServerTiming {
  /** The engine time in ms, or null with no `engine` metric. */
  engineMs: number | null;
  /** Whether the answer came from the cache of the server. */
  cacheHit: boolean;
}

/** Reads the metrics `engine;dur=<ms>` and `cache;desc=hit` of a `Server-Timing` header. */
export function serverTiming(header: string | null): ServerTiming {
  const out: ServerTiming = { engineMs: null, cacheHit: false };
  for (const metric of (header ?? "").split(",")) {
    const [name, ...params] = metric.split(";").map((x) => x.trim());
    const param = (k: string) => {
      const p = params.find((x) => x.toLowerCase().startsWith(`${k}=`));
      return p ? p.slice(k.length + 1).replace(/^"|"$/g, "") : null;
    };
    if (name === "engine") {
      const d = Number(param("dur"));
      if (Number.isFinite(d)) out.engineMs = d;
    } else if (name === "cache" && param("desc") === "hit") {
      out.cacheHit = true;
    }
  }
  return out;
}

export interface QueryResult {
  comparison?: QueryDiffOut;
  out: PathAnswer | SetAnswer;
  timing: ServerTiming;
}

export interface TraceResult extends QueryResult {
  twin: string;
  qid: string;
  down: readonly string[];
  ms: number;
}

/** Reuse only the displayed trace of this exact snapshot and ordered scenario. */
export async function queryForMap(
  twin: string,
  qid: string,
  down: readonly string[],
  current?: TraceResult | null,
  against?: string | null,
  signal?: AbortSignal,
) {
  const start = performance.now();
  const same = current && twin !== "store" && current.twin === twin && current.qid === qid &&
    (down.length ? current.out.twin.base : current.out.twin.id) === twin &&
    down.length === current.down.length && down.every((d, i) => d === current.down[i]);
  const result = same ? current : await getQuery(twin, qid, down, true, against, signal);
  const resolved = down.length ? result.out.twin.base : result.out.twin.id;
  // A full answer without the drawing still has a separate drawing resource.
  const drawing = result.out.drawing ?? await getPathDrawing(resolved, qid, down, signal);
  if (drawing.twin.id !== result.out.twin.id) throw new Error("The path drawing belongs to another snapshot.");
  const trace = same && current.out.drawing ? current : {
    ...result, twin: resolved, qid, down: [...down], ms: performance.now() - start, out: { ...result.out, drawing },
  };
  return { trace, drawing };
}

function fullParams(twin: string, drawing: boolean, against?: string | null) {
  const q = new URLSearchParams({ form: "full", compact: "true" });
  if (against && against !== "store" && twin !== "store") q.set("against", against);
  if (drawing) q.set("drawing", "true");
  return q;
}

async function readAnswer(r: Response, twin: string, down: readonly string[]): Promise<QueryResult> {
  const data = (await r.json()) as CompactTrace | ((PathAnswer | SetAnswer) & { comparison?: QueryDiffOut });
  if (data.kind === "compact_trace" && !("trace" in data)) throw new Error("Missing compact trace dictionary.");
  const out = "trace" in data ? expandTrace(data) : data;
  if (out.twin && twin !== "store" && (down.length ? out.twin.base : out.twin.id) !== twin) {
    throw new Error("The trace belongs to another snapshot.");
  }
  return { out, comparison: data.comparison, timing: serverTiming(r.headers.get("server-timing")) };
}

/** Use the GET that follows the 303, including its timing and resolved snapshot. */
export async function runQuery(twin: string, body: Record<string, unknown>, drawing: boolean, down: readonly string[] = [], against?: string | null) {
  const made = await postQuery(twin, body, down, fullParams(twin, drawing, against));
  // A redirect without a form returns only the summary.
  const result = made.url.searchParams.get("form") === "full"
    ? await readAnswer(made.response, made.twin, down)
    : await getQuery(made.twin, made.qid, down, drawing, against);
  return { twin: made.twin, qid: made.qid, ...result };
}

/** The full form of a query answer, with the server timing of the response. */
export async function getQuery(
  twin: string,
  qid: string,
  down: readonly string[] = [],
  drawing = false,
  against?: string | null,
  signal?: AbortSignal,
): Promise<QueryResult> {
  const q = fullParams(twin, drawing, against);
  for (const d of down) q.append("down", d);
  const r = await send(`/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}?${q.toString()}`, {
    headers: { accept: "application/json" }, signal,
  });
  const result = await readAnswer(r, twin, down);
  signal?.throwIfAborted();
  return result;
}

/** The URL of the resource of one trace step. */
export function stepUrl(
  twin: string,
  qid: string,
  branch: number,
  step: number,
  replyOf: number | null,
  down: readonly string[] = [],
): string {
  const base = `/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}/branches/${branch}/steps/${step}`;
  const q = new URLSearchParams();
  if (replyOf !== null) q.set("reply_of", String(replyOf));
  for (const d of down) q.append("down", d);
  const qs = q.toString();
  return qs ? `${base}?${qs}` : base;
}

/** The URL of the masked source lines of a span of a twin. */
export function sourceUrl(twin: string, span: Span): string {
  const file = encodeURIComponent(span.file);
  return `/v1/twins/${encodeURIComponent(twin)}/sources?file=${file}&lines=${span.first_line}-${span.last_line}`;
}

/** The masked source lines of a span of a twin. */
function servedTwin(twin: string, body: { twin?: Twin }): string {
  const id = body.twin?.id;
  if (id && twin !== "store" && id !== twin) throw new Error("The evidence belongs to another snapshot.");
  return id ?? twin;
}

export async function getSourceLines(twin: string, span: Span, signal?: AbortSignal): Promise<SourceText> {
  const body = await getJson<components["schemas"]["SourceLinesOut"]>(sourceUrl(twin, span), signal);
  servedTwin(twin, body);
  if (body.source.file && body.source.file !== span.file) throw new Error("The evidence belongs to another source.");
  return body.source;
}

/** The maximum number of lines of one answer of the config text. */
export const CONFIG_PAGE = 2000;

/** The config sections of a device of a twin. */
export async function configSections(twin: string, device: string, signal?: AbortSignal) {
  const q = new URLSearchParams({ device });
  const body = await getJson<{ twin?: Twin; sections: ConfigSection[] }>(`/v1/twins/${encodeURIComponent(twin)}/config/sections?${q.toString()}`, signal);
  return { twin: servedTwin(twin, body), sections: body.sections };
}

export async function listConfigSections(twin: string, device: string): Promise<ConfigSection[]> {
  return (await configSections(twin, device)).sections;
}

/** The lines of a config section of a device from the line `first`, at most `CONFIG_PAGE` lines, with the secrets in clear. */
export async function getConfigText(twin: string, device: string, section: string, first: number, signal?: AbortSignal): Promise<ConfigText> {
  const q = new URLSearchParams({ device, section, lines: `${first}-${first + CONFIG_PAGE - 1}` });
  const body = await getJson<{ twin?: Twin; config: ConfigText }>(`/v1/twins/${encodeURIComponent(twin)}/config?${q.toString()}`, signal);
  servedTwin(twin, body);
  return body.config;
}

/** The catalog of the tables. */
export async function getCatalog(): Promise<TablesOut> {
  return getJson("/v1/tables");
}

/** The answer of a table request, by its path and query below the origin. */
export async function getTable<T>(path: string, signal?: AbortSignal): Promise<T> {
  return getJson(path, signal);
}

/** One page of the coverage report of a twin. */
export async function getCoverage(twin: string, limit: number, cursor: string | null, signal?: AbortSignal): Promise<TableOut> {
  const q = new URLSearchParams({ limit: String(limit) });
  if (cursor) q.set("cursor", cursor);
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/coverage?${q.toString()}`, signal);
}

/** One page of the unhandled paths of one device, from the table coverage. */
export async function getUnhandled(twin: string, device: string, limit: number, cursor: string | null, signal?: AbortSignal): Promise<TableOut> {
  const q = new URLSearchParams({ device, limit: String(limit) });
  if (cursor) q.set("cursor", cursor);
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/tables/coverage/rows?${q.toString()}`, signal);
}

/** One page of rows of a table, with the filters, columns and limit as query parameters. */
export async function tableRows(twin: string, table: string, params: Record<string, string>, signal?: AbortSignal): Promise<TableOut> {
  const q = new URLSearchParams(params).toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/tables/${encodeURIComponent(table)}/rows?${q}`, signal);
}

/** The distinct values of columns of a table with their counts, with the filters as query parameters. */
export async function tableUnique(twin: string, table: string, params: Record<string, string>, signal?: AbortSignal): Promise<UniqueOut> {
  const q = new URLSearchParams(params).toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/tables/${encodeURIComponent(table)}/unique?${q}`, signal);
}

/** The topology of a twin, with the parameters `layer`, `device`, `around` and `hops`. */
export async function getTopology(twin: string, params: Record<string, string> | URLSearchParams, signal?: AbortSignal): Promise<TopologyOut> {
  const q = new URLSearchParams(params).toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/topology${q ? `?${q}` : ""}`, signal);
}

/** The URL of the topology of a twin in a file form, with the parameter `format`. */
export function topologyFileUrl(twin: string, params: Record<string, string>): string {
  return `/v1/twins/${encodeURIComponent(twin)}/topology?${new URLSearchParams(params).toString()}`;
}

/** The drawing of the paths of a query answer. */
export async function getPathDrawing(twin: string, qid: string, down: readonly string[] = [], signal?: AbortSignal): Promise<TopologyOut> {
  const q = new URLSearchParams();
  for (const d of down) q.append("down", d);
  const qs = q.toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}/topology${qs ? `?${qs}` : ""}`, signal);
}

/** The brief form `steps` of a query answer: the branches with their steps and verdicts. */
export async function getQuerySteps(twin: string, qid: string, down: readonly string[] = []): Promise<PathBrief | SetBrief> {
  const q = new URLSearchParams({ form: "steps" });
  for (const d of down) q.append("down", d);
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}?${q.toString()}`);
}

/** The whole inventory as stored. */
export async function getInventory(signal?: AbortSignal): Promise<Inventory> {
  return getJson("/v1/inventory", signal);
}

/** A page of assigned site names. Versions are decimal strings, independent of the twin. */
export async function getSiteNames(q: string, offset: number, version: string | null, signal: AbortSignal): Promise<components["schemas"]["SiteNames"]> {
  const params = new URLSearchParams({ q, offset: String(offset) });
  if (version !== null) params.set("version", version);
  return getJson(`/v1/inventory/site-names?${params}`, signal);
}

export async function getSiteMembers(site: string, signal: AbortSignal): Promise<components["schemas"]["SiteAssignments"]> {
  return getJson(`/v1/inventory/site-members?${new URLSearchParams({ site })}`, signal);
}

export async function getDeviceSites(names: string[], version: string | null, signal: AbortSignal): Promise<components["schemas"]["SiteAssignments"]> {
  const params = new URLSearchParams();
  for (const name of names) params.append("device", name);
  if (version !== null) params.set("version", version);
  return getJson(`/v1/inventory/device-sites?${params}`, signal);
}

/** The devices of the inventory with the settings of their groups resolved. */
export async function getResolvedDevices(): Promise<ResolvedDevice[]> {
  const body = await getJson<{ devices: ResolvedDevice[] }>("/v1/inventory/devices");
  return body.devices;
}

/** The ignored devices, in name order. */
export async function listIgnoredDevices(): Promise<IgnoredDevice[]> {
  const body = await getJson<{ devices: IgnoredDevice[] }>("/v1/inventory/ignored-devices");
  return body.devices;
}

/** Whether the server has the secret key of the managed credentials, and its id. */
export async function getSecretKey(): Promise<SecretKeyOut> {
  return getJson("/v1/inventory/secret-key");
}

/** The Git sources of the scenarios and the suites. */
export async function listGithubSources(): Promise<GithubSource[]> {
  const body = await getJson<{ sources: GithubSource[] }>("/v1/github-sources");
  return body.sources;
}

export async function putGithubSource(slug: string, body: GithubSourcePut): Promise<GithubSource> {
  return sendJson("PUT", `/v1/github-sources/${encodeURIComponent(slug)}`, body);
}

export async function deleteGithubSource(slug: string): Promise<void> {
  await send(`/v1/github-sources/${encodeURIComponent(slug)}`, { method: "DELETE", headers: { accept: "application/json" } });
}

/** Syncs the Git source `slug` and gives its state after the sync. */
export async function syncGithubSource(slug: string): Promise<GithubSource> {
  const r = await send(`/v1/github-sources/${encodeURIComponent(slug)}/sync`, { method: "POST", headers: { accept: "application/json" } });
  return (await r.json()) as GithubSource;
}

/** The vendors that have a collector, with their transport. */
export async function getVendors(): Promise<Vendors> {
  return getJson("/v1/inventory/vendors");
}

/** The SSH pin of each inventory device in the newest snapshot of the store. */
export async function getSshPins(): Promise<SshPin[]> {
  const body = await getJson<{ pins: SshPin[] }>("/v1/inventory/ssh-pins");
  return body.pins;
}

/** Makes or replaces a record of the inventory; the answer is the inventory version. */
async function put(path: string, body: unknown): Promise<number> {
  return (await sendJson<{ version: number }>("PUT", path, body)).version;
}

export const putDevice = (d: Device) => put(`/v1/inventory/devices/${encodeURIComponent(d.name)}`, d);
export const putGroup = (g: Group) => put(`/v1/inventory/groups/${encodeURIComponent(g.name)}`, g);
export const putCredential = (c: Credential | CredentialPut) => put(`/v1/inventory/credentials/${encodeURIComponent(c.name)}`, c);
export const putRoute = (r: Route) => put(`/v1/inventory/routes/${encodeURIComponent(r.name)}`, r);
export const putJumpHost = (j: JumpHost) => put(`/v1/inventory/jump-hosts/${encodeURIComponent(j.name)}`, j);
export const putCollection = (c: Collection) => put("/v1/inventory/collection", c);

/** Requests a collection now; the answer is the requested devices. */
async function collect(path: string): Promise<string[]> {
  const r = await send(path, { method: "POST", headers: { accept: "application/json" } });
  return ((await r.json()) as { devices: string[] }).devices;
}
/** Requests a new SSH host key pin of a device; the answer is the device. */
export async function replacePin(name: string): Promise<string> {
  const r = await send(`/v1/inventory/devices/${encodeURIComponent(name)}/replace-pin`, { method: "POST", headers: { accept: "application/json" } });
  return ((await r.json()) as { device: string }).device;
}

/** Requests a site import of a device; the answer is the device. */
export async function importSites(name: string): Promise<string> {
  const r = await send(`/v1/inventory/devices/${encodeURIComponent(name)}/import-sites`, { method: "POST", headers: { accept: "application/json" } });
  return ((await r.json()) as { device: string }).device;
}

export const collectDevice = (name: string) => collect(`/v1/inventory/devices/${encodeURIComponent(name)}/collect`);
export const collectGroup = (name: string) => collect(`/v1/inventory/groups/${encodeURIComponent(name)}/collect`);

/** Removes a record of the inventory; the answer is the inventory version. */
async function del(path: string): Promise<number> {
  const r = await send(path, { method: "DELETE", headers: { accept: "application/json" } });
  return ((await r.json()) as { version: number }).version;
}

export const deleteDevice = (name: string) => del(`/v1/inventory/devices/${encodeURIComponent(name)}`);
export const deleteGroup = (name: string) => del(`/v1/inventory/groups/${encodeURIComponent(name)}`);
export const deleteCredential = (name: string) => del(`/v1/inventory/credentials/${encodeURIComponent(name)}`);
export const deleteRoute = (name: string) => del(`/v1/inventory/routes/${encodeURIComponent(name)}`);
export const deleteJumpHost = (name: string) => del(`/v1/inventory/jump-hosts/${encodeURIComponent(name)}`);

/** Adds a device name to the ignored devices; the answer is the inventory version. */
export async function ignoreDevice(name: string): Promise<number> {
  const r = await send(`/v1/inventory/ignored-devices/${encodeURIComponent(name)}`, { method: "PUT", headers: { accept: "application/json" } });
  return ((await r.json()) as { version: number }).version;
}

export const stopIgnoringDevice = (name: string) => del(`/v1/inventory/ignored-devices/${encodeURIComponent(name)}`);

/** Each cursor belongs to the identity and schema served on page one. */
export async function* rowPages(twin: string, table: string, filter: Record<string, string>, signal?: AbortSignal) {
  const params = { ...filter };
  delete params["cursor"];
  for (let attempt = 0; ; attempt++) {
    let identity = twin;
    let first: TableOut | undefined;
    let cursor: string | null = null;
    const visited = new Set<string>();
    try {
      do {
        signal?.throwIfAborted();
        const page = await tableRows(identity, table, cursor ? { ...params, cursor } : params, signal);
        const served = page.twin?.id;
        if ((first || page.next_cursor) && (!served || served === "store")) throw new Error("Missing snapshot identity for the next page.");
        if (served && identity !== "store" && served !== identity) {
          throw new ApiProblem(410, "snapshot_replaced", "The table belongs to another snapshot.");
        }
        if (first && (page.total !== first.total || page.columns.length !== first.columns.length ||
          page.columns.some((column, i) => column !== first!.columns[i]))) {
          throw new Error("The table changed during the read.");
        }
        if (served) identity = served;
        const restart = !first;
        first ??= page;
        cursor = page.next_cursor ?? null;
        if (cursor && visited.has(cursor)) throw new Error("The table repeated a cursor.");
        if (cursor) visited.add(cursor);
        yield { page, restart };
      } while (cursor);
      return;
    } catch (e) {
      if (attempt || twin !== "store" || "against" in filter || !(e instanceof ApiProblem && e.code === "snapshot_replaced")) throw e;
    }
  }
}

/** A live read can restart once. Its new first page replaces every prior row. */
export async function allRows(twin: string, table: string, filter: Record<string, string> = {}, signal?: AbortSignal) {
  const rows: unknown[][] = [];
  let columns: string[] = [];
  let served = twin;
  for await (const { page, restart } of rowPages(twin, table, { ...filter, limit: "1000" }, signal)) {
    if (restart) rows.length = 0;
    columns = page.columns;
    served = page.twin?.id ?? twin;
    rows.push(...page.rows);
  }
  return { columns, rows, twin: served };
}

/** The named scenarios of the server. */
export async function listScenarios(): Promise<ScenariosOut> {
  return getJson("/v1/scenarios");
}

/** Makes a named scenario pinned to `base` (or the newest snapshot when omitted). */
export async function createScenario(body: ScenarioIn): Promise<ScenarioOut> {
  return sendJson("POST", "/v1/scenarios", body);
}

/** One named scenario, at its current revision or a named revision. */
export async function getScenario(name: string, revision?: string | null): Promise<ScenarioOut> {
  const q = revision ? `?revision=${encodeURIComponent(revision)}` : "";
  return getJson(`/v1/scenarios/${encodeURIComponent(name)}${q}`);
}

/** Changes the base, the description, the suites or the name of a named scenario. */
export async function patchScenario(name: string, body: ScenarioPatchIn): Promise<ScenarioOut> {
  return sendJson("PATCH", `/v1/scenarios/${encodeURIComponent(name)}`, body);
}

/** Restores an earlier revision (or `"base"`) of a named scenario as a new revision. */
export async function revertScenario(name: string, body: RevertIn): Promise<ScenarioOut> {
  return sendJson("POST", `/v1/scenarios/${encodeURIComponent(name)}/revert`, body);
}

/** Copies a named scenario into a new named scenario. */
export async function cloneScenario(name: string, body: CloneIn): Promise<ScenarioOut> {
  return sendJson("POST", `/v1/scenarios/${encodeURIComponent(name)}/clone`, body);
}

/** The write is confirmed, so close the editor even when the scenario cannot be displayed. */
export class LayerSaved extends Error {}

/** An answer can be lost after the write. A busy server refused the request before the write. */
function uncertainAdd(e: unknown): boolean {
  if (!(e instanceof ApiProblem)) return true;
  if (e.status === 503) return !e.code || e.code === "time_limit" || e.code === "resource_limit";
  return e.status === 408 || e.status >= 500;
}

/** Reject an incomplete answer before it can replace the active session. */
function savedScenario(out: ScenarioOut | null, name: string): out is ScenarioOut {
  return out?.rsim_json === 2 && out.kind === "scenario" && out.scenario === name &&
    typeof out.revision === "string" && /^r[1-9]\d*$/.test(out.revision) &&
    typeof out.twin?.id === "string" && Array.isArray(out.layers) && Array.isArray(out.revisions);
}

/** Appends once. Only a receipt lookup may follow a lost answer, even on an older server. */
export async function addScenarioLayer(name: string, body: LayerIn): Promise<ScenarioOut> {
  const path = `/v1/scenarios/${encodeURIComponent(name)}/layers`;
  // getRandomValues also works on a local HTTP server.
  const key = Array.from(crypto.getRandomValues(new Uint8Array(16)), (n) => n.toString(16).padStart(2, "0")).join("");
  const headers = { ...JSON_HEADERS, "idempotency-key": key };
  const layer = JSON.stringify(body);
  try {
    const response = await send(path, { method: "POST", headers, body: layer });
    const out = (await response.json()) as ScenarioOut;
    if (savedScenario(out, name)) return out;
  } catch (e) {
    if (!uncertainAdd(e)) throw e;
  }

  let revision: string;
  try {
    const response = await send(path, { method: "POST", headers, body: `{"receipt_for":${layer}}` });
    const receipt = (await response.json()) as components["schemas"]["LayerReceipt"];
    if (receipt.rsim_json !== 2 || receipt.kind !== "layer_receipt" || receipt.scenario !== name ||
        typeof receipt.revision !== "string" || !/^r[1-9]\d*$/.test(receipt.revision)) {
      throw new Error("Invalid layer receipt");
    }
    revision = receipt.revision;
  } catch {
    throw new Error(`Save unconfirmed. Reopen ${name} and check its layers before adding this one again.`);
  }

  // A later edit may have changed the head. Never show an old revision as current.
  const current = await getScenario(name).catch(() => null);
  if (savedScenario(current, name) && current.revision === revision) return current;
  throw new LayerSaved(`Layer saved to ${name} at ${revision}. Reopen the scenario. Do not add the layer again.`);
}

/** Updates a layer of a named scenario with its `If-Match` ETag. */
export async function changeScenarioLayer(name: string, layer: number, etag: string, body: LayerChange): Promise<ScenarioOut> {
  const r = await send(`/v1/scenarios/${encodeURIComponent(name)}/layers/${layer}`, {
    method: "PATCH",
    headers: { ...JSON_HEADERS, "if-match": etag },
    body: JSON.stringify(body),
  });
  return (await r.json()) as ScenarioOut;
}

/** Deletes a layer of a named scenario with its `If-Match` ETag. */
export async function deleteScenarioLayer(name: string, layer: number, etag: string): Promise<ScenarioOut> {
  const r = await send(`/v1/scenarios/${encodeURIComponent(name)}/layers/${layer}`, {
    method: "DELETE",
    headers: { accept: "application/json", "if-match": etag },
  });
  return (await r.json()) as ScenarioOut;
}

/** Removes a named scenario. */
export async function deleteScenario(name: string): Promise<void> {
  await send(`/v1/scenarios/${encodeURIComponent(name)}`, { method: "DELETE", headers: { accept: "application/json" } });
}

/** The portable form `rsim_scenario_spec: 1` of a named scenario, at its current revision or a named revision. */
export async function exportScenario(name: string, revision?: string | null): Promise<ScenarioSpec> {
  const q = new URLSearchParams({ format: "spec" });
  if (revision) q.set("revision", revision);
  return getJson(`/v1/scenarios/${encodeURIComponent(name)}/export?${q.toString()}`);
}

/** Makes a named scenario from a portable scenario or a scenario file. */
export async function importScenario(body: ScenarioImportIn): Promise<ScenarioOut> {
  return sendJson("POST", "/v1/scenarios/import", body);
}

/** The drafts of the user. */
export async function listDrafts(): Promise<ScenariosOut> {
  return getJson("/v1/drafts");
}

/** Makes a draft on a base snapshot or as a copy of a named scenario, with an optional first layer. */
export async function createDraft(body: DraftIn): Promise<ScenarioOut> {
  return sendJson("POST", "/v1/drafts", body);
}

/** One draft, at its current revision or a named revision. */
export async function getDraft(id: string, revision?: string | null): Promise<ScenarioOut> {
  const q = revision ? `?revision=${encodeURIComponent(revision)}` : "";
  return getJson(`/v1/drafts/${encodeURIComponent(id)}${q}`);
}

/** Removes a draft. */
export async function deleteDraft(id: string): Promise<void> {
  await send(`/v1/drafts/${encodeURIComponent(id)}`, { method: "DELETE", headers: { accept: "application/json" } });
}

/** Changes the base, the description or the suites of a draft. */
export async function rebaseDraft(id: string, body: ScenarioPatchIn): Promise<ScenarioOut> {
  return sendJson("PATCH", `/v1/drafts/${encodeURIComponent(id)}`, body);
}

/** Restores an earlier revision (or `"base"`) of a draft as a new revision. */
export async function revertDraft(id: string, body: RevertIn): Promise<ScenarioOut> {
  return sendJson("POST", `/v1/drafts/${encodeURIComponent(id)}/revert`, body);
}

/** Appends a layer to a draft. */
export async function addDraftLayer(id: string, body: LayerIn): Promise<ScenarioOut> {
  return sendJson("POST", `/v1/drafts/${encodeURIComponent(id)}/layers`, body);
}

/** Updates a layer of a draft with its `If-Match` ETag. */
export async function changeDraftLayer(id: string, layer: number, etag: string, body: LayerChange): Promise<ScenarioOut> {
  const r = await send(`/v1/drafts/${encodeURIComponent(id)}/layers/${layer}`, {
    method: "PATCH",
    headers: { ...JSON_HEADERS, "if-match": etag },
    body: JSON.stringify(body),
  });
  return (await r.json()) as ScenarioOut;
}

/** Deletes a layer of a draft with its `If-Match` ETag. */
export async function deleteDraftLayer(id: string, layer: number, etag: string): Promise<ScenarioOut> {
  const r = await send(`/v1/drafts/${encodeURIComponent(id)}/layers/${layer}`, {
    method: "DELETE",
    headers: { accept: "application/json", "if-match": etag },
  });
  return (await r.json()) as ScenarioOut;
}

/** The portable form `rsim_scenario_spec: 1` of a draft. */
export async function exportDraft(id: string, revision?: string | null): Promise<ScenarioSpec> {
  const q = revision ? `?revision=${encodeURIComponent(revision)}` : "";
  return getJson(`/v1/drafts/${encodeURIComponent(id)}/export${q}`);
}

/** Makes a draft the named scenario `name` and removes the draft. */
export async function promoteDraft(id: string, name: string): Promise<ScenarioOut> {
  return sendJson("POST", `/v1/drafts/${encodeURIComponent(id)}/promote`, { name });
}

/** The guardrail suites configured on the server. */
export async function listSuites(signal?: AbortSignal): Promise<SuitesOut> {
  return getJson("/v1/suites", signal);
}

/** The impact report of `twin` compared against `against` (or its base snapshot). */
export async function getImpact(
  twin: string,
  opts: { against?: string | null; suites?: readonly string[]; limit?: number; down?: readonly string[]; signal?: AbortSignal } = {},
): Promise<ImpactOut> {
  const q = new URLSearchParams();
  if (opts.against) q.set("against", opts.against);
  if (opts.suites) {
    if (!opts.suites.length || opts.suites.some(name => !name.trim() || name.includes(","))) {
      throw new Error("Select the suites to evaluate.");
    }
    q.set("suite", opts.suites.join(","));
  }
  if (opts.limit !== undefined) q.set("limit", String(opts.limit));
  for (const d of opts.down ?? []) q.append("down", d);
  const qs = q.toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/impact${qs ? `?${qs}` : ""}`, opts.signal);
}

/** Never combine two interactions with different revisions, layer order or base snapshots. */
export async function traceComparison(
  result: Pick<TraceResult, "out" | "qid" | "twin" | "comparison"> & { down?: readonly string[] },
  base: string,
  signal?: AbortSignal,
): Promise<QueryDiffOut> {
  const { twin, qid, down = [], comparison } = result;
  const actual = result.out.twin;
  const matches = (d: QueryDiffOut) => d.qid === qid && d.twin.id === actual.id && d.against.id === base;
  if (comparison && twin !== "store" && base !== "store" &&
      (down.length ? actual.base : actual.id) === twin && matches(comparison)) return comparison;
  const response = await getQueryDiff(twin, qid, base, down, signal);
  if (!matches(response)) throw new Error("The comparison belongs to another query or snapshot.");
  return response;
}

/** The difference of a query answer between `twin` and `against`. */
export async function getQueryDiff(
  twin: string,
  qid: string,
  against: string,
  down: readonly string[] = [],
  signal?: AbortSignal,
): Promise<QueryDiffOut> {
  const q = new URLSearchParams({ against });
  for (const d of down) q.append("down", d);
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}/diff?${q.toString()}`, signal);
}

/** The difference of a table between `twin` and `against`. */
export async function getTableDiff(twin: string, table: string, against: string, params: Record<string, string> = {}): Promise<TableDiffOut> {
  const q = new URLSearchParams({ ...params, against });
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/tables/${encodeURIComponent(table)}/diff?${q.toString()}`);
}

/** The blast radius of `twin` compared against `against` (or its base snapshot) for a set query. */
export async function runBlastRadius(
  twin: string,
  body: Record<string, unknown>,
  opts: { against?: string | null; down?: readonly string[] } = {},
): Promise<BlastRadiusOut> {
  const q = new URLSearchParams();
  if (opts.against) q.set("against", opts.against);
  for (const d of opts.down ?? []) q.append("down", d);
  const qs = q.toString();
  return sendJson("POST", `/v1/twins/${encodeURIComponent(twin)}/blast-radius${qs ? `?${qs}` : ""}`, body);
}

/** The N-1 link failure sweep of `twin` for a set query. */
export async function runSweep(
  twin: string,
  body: Record<string, unknown>,
  opts: { down?: readonly string[] } = {},
): Promise<SweepOut> {
  const q = new URLSearchParams();
  for (const d of opts.down ?? []) q.append("down", d);
  const qs = q.toString();
  return sendJson("POST", `/v1/twins/${encodeURIComponent(twin)}/sweep${qs ? `?${qs}` : ""}`, body);
}
