// View adapters for the installed, body-only protocol.
import { ApiProblem, keep, recall, unavailable } from "./session";
import { send as installed } from "./request";
import { access } from "./access";
import { confirmation, currentPin, proposal } from "./pins";
import type { CurrentPin } from "../inventory/model";
export { ApiProblem, identify as getMe, onUnauthorized } from "./session";
export { signOut, signIn, setUp } from "./access";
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
  NewToken,
  PathAnswer,
  SetAnswer,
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

async function send(path:string, init:RequestInit = {}):Promise<Response>{
  try { return await installed(path,init); }
  catch(e) {
    if (e instanceof ApiProblem && e.status === 410) {
      const requested = /^\/v1\/twins\/([^/?]+)/.exec(path)?.[1];
      if (requested) replacedRun?.(requested);
    }
    throw e;
  }
}

const JSON_HEADERS = { "content-type": "application/json", accept: "application/json" };

async function getJson<T>(path: string): Promise<T> {
  const r = await send(path, { headers: { accept: "application/json" } });
  return (await r.json()) as T;
}

/** Sends a JSON body and reads the JSON answer. */
async function sendJson<T>(method: string, path: string, body: unknown): Promise<T> {
  const r = await send(path, { method, headers: JSON_HEADERS, body: JSON.stringify(body) });
  return (await r.json()) as T;
}

/** Stable server handles stay in the current volatile view. The numeric row
 * id exists solely for the legacy table component. Never send it as a handle. */
type DirectoryRow = Record<string, unknown>;
function indexed<T>(kind: string, rows: DirectoryRow[]): T[] {
  return rows.map(row=>{
    const key = kind + ":row:" + JSON.stringify([row.handle,row.provider,row.external_group,row.tier]);
    const id = recall<number>(key) ?? ((recall<number>("nextRow") ?? 0) + 1);
    keep("nextRow", Math.max(id, recall<number>("nextRow") ?? 0));
    keep(key,id);
    keep(kind + ":" + id, row);
    return { ...row, id } as T;
  });
}
function selected(kind: string,id: number) {
  return recall<DirectoryRow>(kind + ":" + id) ?? unavailable();
}
function tokenRows<T>(kind:string,rows:DirectoryRow[]) {
  return indexed<T>(kind,rows.map(r=>({...r, user:r.subject, name:r.label, created_at:r.issued_at, revoked:false})));
}
export async function listTokens(): Promise<TokenInfo[]> {
  const {tokens} = await getJson<{tokens:DirectoryRow[]}>("/v1/auth/tokens");
  return tokenRows<TokenInfo>("own",tokens);
}

export async function createToken(body: TokenIn): Promise<NewToken> {
  const { value } = await access({ operation:"issue", name:body.name, scopes:body.scopes,
    tables:body.allowed_tables ?? [], days:body.expires_days ?? 30 });
  if (typeof value.token !== "string" || !/^rsim_[0-9a-f]{64}$/.test(value.token)) return unavailable();
  const info = (await listTokens()).find(row=>selected("own",row.id).handle === value.handle);
  if (!info) return unavailable();
  return {token:value.token,info};
}
export async function revokeToken(id: number): Promise<void> {
  await access({operation:"revoke",handle:selected("own",id).handle});
}
export async function listUsers(): Promise<User[]> {
  const {users} = await getJson<{users:DirectoryRow[]}>("/v1/admin/users");
  for (const user of users) keep("user:" + user.name, user.subject);
  return users.map(u=>({...u,disabled:!u.enabled})) as unknown as User[];
}
export async function putUser(name: string, body: UserIn): Promise<User> {
  await access({operation:"user", name, tier:body.tier ?? "", enabled:!body.disabled,
    own_tokens:body.manage_own_api_keys === true, reset:!!body.password},undefined,body.password ?? undefined);
  return (await listUsers()).find(u=>u.name===name) ?? unavailable();
}
export async function deleteUser(name:string) {
  const subject = recall<string>("user:" + name);
  if (!subject) return unavailable();
  await access({operation:"disable_user", subject});
}
export async function listTiers(): Promise<AccessTier[]> {
  return (await getJson<{ tiers: AccessTier[] }>("/v1/admin/tiers")).tiers;
}
export async function putTier(name: string, body: TierIn): Promise<AccessTier> {
  await access({operation:"tier",name,scopes:body.scopes,tables:body.allowed_tables,own_tokens:body.default_own_tokens});
  return (await listTiers()).find(t=>t.name===name) ?? unavailable();
}
export async function deleteTier(name: string) { await access({operation:"retire_tier",name}); }
export async function listSsoProviders(): Promise<SsoProvider[]> {
  const { providers } = await getJson<{ providers: SsoProvider[] }>("/v1/admin/sso/providers");
  return providers.map(p=>({...p, idp_certificates: p.idp_certificates ?? []}));
}
/** Provider setup is a complete, explicitly pinned public policy. */
export async function putSsoProvider(slug: string, body: SsoProviderPut): Promise<SsoProvider> {
  const provider = {...body,slug};
  if (!("verification_keys" in provider)) throw new ApiProblem(400,"invalid","Import a pinned provider policy.");
  await access({operation:"provider",provider});
  return (await listSsoProviders()).find(p=>p.slug===slug) ?? unavailable();
}
export async function deleteSsoProvider(slug: string) { await access({operation:"retire_provider",provider:slug}); }
export async function listGroupMappings(): Promise<GroupMapping[]> {
  const {mappings}=await getJson<{mappings:DirectoryRow[]}>("/v1/admin/groups");
  return indexed<GroupMapping>("mapping",mappings);
}
export async function createGroupMapping(body:GroupMappingIn):Promise<GroupMapping>{
  await access({operation:"mapping",provider:body.provider,group:body.external_group,tier:body.tier,
    own_tokens:body.manage_own_api_keys,enabled:body.enabled});
  return (await listGroupMappings()).find(m=>m.provider===body.provider && m.external_group===body.external_group && m.tier===body.tier) ?? unavailable();
}
export async function putGroupMapping(id:number,body:GroupMappingIn) {
  const prior = selected("mapping",id);
  if (prior.provider!==body.provider || prior.external_group!==body.external_group || prior.tier!==body.tier)
    throw new ApiProblem(400,"invalid","Retire the old mapping before changing its identity.");
  return createGroupMapping(body);
}
export async function deleteGroupMapping(id:number) {
  const row=selected("mapping",id);
  await access({operation:"retire_mapping", provider:row.provider, group:row.external_group, tier:row.tier});
}
export async function listAdminTokens(): Promise<AdminTokenInfo[]> {
  const {tokens} = await getJson<{tokens:DirectoryRow[]}>("/v1/admin/tokens");
  return tokenRows<AdminTokenInfo>("all",tokens);
}
export async function revokeAdminToken(id:number) {
  const row = selected("all",id);
  await access({operation:"revoke_delegation",subject:row.subject,handle:row.handle});
}
export async function getAuthSettings():Promise<AuthSettings>{ return getJson("/v1/admin/settings"); }
export async function putAuthSettings(body:AuthSettings): Promise<AuthSettings>{
  await access({operation:"settings",local_enabled:body.local_enabled,sso_token_max_days:body.sso_token_max_days});
  return getAuthSettings();
}
export async function listAuthEvents(before?:number|null,limit=100):Promise<AuthEventPage>{
  const offset = before ?? 0;
  const page = await getJson<{events:DirectoryRow[];next_offset:number|null}>("/v1/admin/events?offset="+offset+"&limit="+limit);
  return {events:page.events.map((row,i)=>({id:offset+i+1,at:String(row.recorded_at),subject:String(row.subject ?? ""),
    event:String(row.kind),detail:"Operation "+String(row.operation_code)+" / decision "+String(row.reason_code)})),next_before:page.next_offset};
}

export interface TwinRef {
  id: string;
  href?: string;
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

/** Only the authenticated reference crosses the boundary. */
export async function createQuery(
  twin: string,
  body: Record<string, unknown>,
  down: readonly string[] = [],
): Promise<{ twin: string; qid: string }> {
  const q = new URLSearchParams();
  for (const d of down) q.append("down", d);
  const qs = q.toString();
  const r = await send(`/v1/twins/${encodeURIComponent(twin)}/queries${qs ? `?${qs}` : ""}`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(body),
  });
  const qid = r.headers.get("x-rsim-query-reference");
  if (!qid || !/^[A-Za-z0-9_-]{32}$/.test(qid)) return unavailable();
  return { twin, qid };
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

/** The full form of a query answer, with the server timing of the response. */
export async function getQuery(
  twin: string,
  qid: string,
  down: readonly string[] = [],
): Promise<{ out: PathAnswer | SetAnswer; timing: ServerTiming }> {
  const q = new URLSearchParams({ form: "full" });
  for (const d of down) q.append("down", d);
  const r = await send(`/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}?${q.toString()}`, {
    headers: { accept: "application/json" },
  });
  const out = (await r.json()) as PathAnswer | SetAnswer;
  return { out, timing: serverTiming(r.headers.get("server-timing")) };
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
export async function getSourceLines(twin: string, span: Span): Promise<SourceText> {
  const body = await getJson<{ source: SourceText }>(sourceUrl(twin, span));
  return body.source;
}

/** The maximum number of lines of one answer of the config text. */
export const CONFIG_PAGE = 2000;

/** The config sections of a device of a twin. */
export async function listConfigSections(twin: string, device: string) {
  const q = new URLSearchParams({ device });
  const body = await getJson<{ twin: Twin; device: string; sections: ConfigSection[] }>(
    `/v1/twins/${encodeURIComponent(twin)}/config/sections?${q.toString()}`);
  const snapshot = body.twin?.id;
  if (!snapshot || !SNAPSHOT_RE.test(snapshot) || (twin !== "store" && twin !== snapshot) ||
      body.device !== device || !Array.isArray(body.sections)) return unavailable();
  return { snapshot, sections:body.sections };
}

/** The lines of a config section of a device from the line `first`, at most `CONFIG_PAGE` lines, with the secrets in clear. */
export async function getConfigText(twin: string, device: string, section: string, first: number): Promise<ConfigText> {
  const q = new URLSearchParams({ device, section, lines: `${first}-${first + CONFIG_PAGE - 1}` });
  if (!SNAPSHOT_RE.test(twin)) return unavailable();
  const body = await getJson<{ twin: Twin; config: ConfigText }>(`/v1/twins/${encodeURIComponent(twin)}/config?${q.toString()}`);
  if (body.twin?.id !== twin || body.config?.device !== device || body.config.section !== section ||
      body.config.first_line !== first || !Array.isArray(body.config.lines) || body.config.lines.length > CONFIG_PAGE) {
    return unavailable();
  }
  return body.config;
}

/** The catalog of the tables. */
export async function getCatalog(): Promise<TablesOut> {
  return getJson("/v1/tables");
}

/** The answer of a table request, by its path and query below the origin. */
export async function getTable<T>(path: string): Promise<T> {
  return getJson(path);
}

/** One page of the coverage report of a twin. */
export async function getCoverage(twin: string, limit: number, cursor: string | null): Promise<TableOut> {
  const q = new URLSearchParams({ limit: String(limit) });
  if (cursor) q.set("cursor", cursor);
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/coverage?${q.toString()}`);
}

/** One page of the unhandled paths of one device, from the table coverage. */
export async function getUnhandled(twin: string, device: string, limit: number, cursor: string | null): Promise<TableOut> {
  const q = new URLSearchParams({ device, limit: String(limit) });
  if (cursor) q.set("cursor", cursor);
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/tables/coverage/rows?${q.toString()}`);
}

/** One page of rows of a table, with the filters, columns and limit as query parameters. */
export async function tableRows(twin: string, table: string, params: Record<string, string>): Promise<TableOut> {
  const q = new URLSearchParams(params).toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/tables/${encodeURIComponent(table)}/rows?${q}`);
}

/** The distinct values of columns of a table with their counts, with the filters as query parameters. */
export async function tableUnique(twin: string, table: string, params: Record<string, string>): Promise<UniqueOut> {
  const q = new URLSearchParams(params).toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/tables/${encodeURIComponent(table)}/unique?${q}`);
}

/** The topology of a twin, with the parameters `layer`, `device`, `around` and `hops`. */
export async function getTopology(twin: string, params: Record<string, string>): Promise<TopologyOut> {
  const q = new URLSearchParams(params).toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/topology${q ? `?${q}` : ""}`);
}

/** The URL of the topology of a twin in a file form, with the parameter `format`. */
export function topologyFileUrl(twin: string, params: Record<string, string>): string {
  return `/v1/twins/${encodeURIComponent(twin)}/topology?${new URLSearchParams(params).toString()}`;
}

/** The drawing of the paths of a query answer. */
export async function getPathDrawing(twin: string, qid: string, down: readonly string[] = []): Promise<TopologyOut> {
  const q = new URLSearchParams();
  for (const d of down) q.append("down", d);
  const qs = q.toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}/topology${qs ? `?${qs}` : ""}`);
}

/** The brief form `steps` of a query answer: the branches with their steps and verdicts. */
export async function getQuerySteps(twin: string, qid: string, down: readonly string[] = []): Promise<PathBrief | SetBrief> {
  const q = new URLSearchParams({ form: "steps" });
  for (const d of down) q.append("down", d);
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}?${q.toString()}`);
}

/** The whole inventory as stored. */
export async function getInventory(): Promise<Inventory> {
  return getJson("/v1/inventory");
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

/** Current, independently approved host pins with resolved inventory names. */
export async function getSshPins(): Promise<SshPin[]> {
  const found = new Map<string, CurrentPin>();
  let offset = 0;
  for (;;) {
    const page = await getJson<{pins: Record<string,unknown>[]; next_offset: number | null}>(
      `/v1/inventory/ssh-pins?limit=200&offset=${offset}`);
    if (!Array.isArray(page.pins) || page.pins.length > 200) return unavailable();
    for (const row of page.pins) {
      const pin = currentPin(row);
      if (!pin) continue;
      if (found.has(pin.device)) return unavailable();
      found.set(pin.device,pin);
    }
    if (page.next_offset === null) return [...found.values()];
    if (page.pins.length !== 200 || page.next_offset !== offset + 200 || page.next_offset > 1_000_000) return unavailable();
    offset = page.next_offset;
  }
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
  const result = await r.json();
  if (result.queued !== true) return unavailable();
  return [decodeURIComponent(path.split("/").at(-2)!)];
}
/** Queue one staged candidate and return the request for the second administrator. */
export async function replacePin(name: string, pin?: SshPin, reviewed = "") {
  if (!pin || !("identity" in pin) || name !== pin.device) return unavailable();
  const body = proposal(pin,reviewed);
  const r = await send(`/v1/inventory/devices/${encodeURIComponent(name)}/replace-pin`, {
    method:"POST", body:JSON.stringify(body),
  });
  return confirmation(await r.json(),body.target);
}

/** Requests a site import of a device; the answer is the device. */
export async function importSites(name: string): Promise<string> {
  const r = await send(`/v1/inventory/devices/${encodeURIComponent(name)}/import-sites`, { method: "POST" });
  if ((await r.json()).queued !== true) return unavailable();
  return name;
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

/** All rows of a table of a twin with the filter parameters `params`, page after page. */
export async function allRows(twin: string, table: string, filter: Record<string, string> = {}): Promise<{ columns: string[]; rows: unknown[][] }> {
  const rows: unknown[][] = [];
  let columns: string[] = [];
  let cursor: string | null = null;
  do {
    const params: Record<string, string> = { ...filter, limit: "1000" };
    if (cursor) params["cursor"] = cursor;
    const page = await tableRows(twin, table, params);
    columns = page.columns;
    rows.push(...page.rows);
    cursor = page.next_cursor ?? null;
  } while (cursor);
  return { columns, rows };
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

/** Appends a layer to a named scenario. */
export async function addScenarioLayer(name: string, body: LayerIn): Promise<ScenarioOut> {
  return sendJson("POST", `/v1/scenarios/${encodeURIComponent(name)}/layers`, body);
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
export async function listSuites(): Promise<SuitesOut> {
  return getJson("/v1/suites");
}

/** The impact report of `twin` compared against `against` (or its base snapshot). */
export async function getImpact(
  twin: string,
  opts: { against?: string | null; suites?: readonly string[]; limit?: number; down?: readonly string[] } = {},
): Promise<ImpactOut> {
  const q = new URLSearchParams();
  if (opts.against) q.set("against", opts.against);
  if (opts.suites && opts.suites.length > 0) q.set("suite", opts.suites.join(","));
  if (opts.limit !== undefined) q.set("limit", String(opts.limit));
  for (const d of opts.down ?? []) q.append("down", d);
  const qs = q.toString();
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/impact${qs ? `?${qs}` : ""}`);
}

/** The difference of a query answer between `twin` and `against`. */
export async function getQueryDiff(
  twin: string,
  qid: string,
  against: string,
  down: readonly string[] = [],
): Promise<QueryDiffOut> {
  const q = new URLSearchParams({ against });
  for (const d of down) q.append("down", d);
  return getJson(`/v1/twins/${encodeURIComponent(twin)}/queries/${encodeURIComponent(qid)}/diff?${q.toString()}`);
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
