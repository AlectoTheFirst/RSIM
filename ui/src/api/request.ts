// Translate the view model's in-memory resource selectors. Every outbound
// request goes through exchange with a fixed, query-free POST destination.
import { selectors, type Call, type Operation } from "./installed";
import { ApiProblem, invoke, keep, recall, unavailable, current, stamp, type Json } from "./session";
import { access } from "./access";

const signed = new Set(["putGithubSource", "deleteGithubSource", "putCredential", "deleteCredential", "replacePin"]);
const dispatch = new Set(["collectDevice", "collectGroup", "importSites", "replacePin", "syncGithubSource"]);
function invalid(): never { throw new ApiProblem(400, "invalid", "Unsupported request."); }
function count(value: string) {
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) return invalid();
  return Number(value);
}
function set(obj: Json, name: string, value: unknown) {
  if (name in obj || !name || name.startsWith("__")) return invalid();
  obj[name] = value;
}
function nonce() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), x => x.toString(16).padStart(2,"0")).join("");
}
function parts(path: string) {
  if (!path.startsWith("/v1/") || path.includes("#")) return invalid();
  const [route, params, extra] = path.split("?");
  if (!route || extra !== undefined) return invalid();
  const segments = route.slice(1).split("/").map(s => decodeURIComponent(s));
  if (segments.some(s => !s || s === "." || s === ".." || /[/\\?#\x00-\x1f]/.test(s))) return invalid();
  return { segments, fields: new URLSearchParams(params) };
}
function splitTwin(call: Call, value: string) {
  if (value === "store") return;
  const [snapshot, scenario, revision, extra] = value.split("~");
  if (!snapshot || extra !== undefined || (!!scenario !== !!revision)) return invalid();
  call.snapshot = snapshot;
  if (scenario && revision) {
    set(call.arguments, "scenario", scenario);
    set(call.arguments, "revision", revision);
  }
}

export function operation(path: string, init: RequestInit = {}): Call {
  const { segments, fields } = parts(path);
  const method = init.method ?? "GET";
  const match = selectors.find(([verb,template]) => {
    const pieces = template.slice(1).split("/");
    return verb === method && pieces.length === segments.length &&
      pieces.every((name,i) => name.startsWith("{") || name === segments[i]);
  });
  if (!match) return invalid();
  const [,pattern,op] = match;
  const table = segments[3] === "tables";
  const operation: Operation = table && op === "listDevices" ? "queryTable" : op;
  const inventory = segments[1] === "inventory";
  const github = segments[1] === "github-sources";
  const body: Json = typeof init.body === "string" ? JSON.parse(init.body) : {};
  if (!body || Array.isArray(body) || typeof body !== "object") return invalid();
  const args: Json = (inventory || github) ? {} : { ...body };
  const call: Call = { operation, arguments: args };
  if (operation === "createScenario") {
    set(args, "scenario", args.name);
    delete args.name;
  }
  if (table && op === "listDevices") args.table = "devices";
  for (const [i, field] of pattern.slice(1).split("/").entries()) {
    if (!field.startsWith("{")) continue;
    const key = field.slice(1,-1);
    const value = segments[i]!;
    if (key === "twin") splitTwin(call, value);
    else if (key === "qid") {
      if (!/^[\w-]{32}$/.test(value)) return invalid();
      set(args, "reference", value);
    } else if (inventory || github) set(args,"name",value);
    else if (["step","branch","n"].includes(key)) set(args, key === "n" ? "layer" : key, count(value));
    else set(args,key,value);
  }
  if (args.reference) {
    // The opaque reference already commits to its overlays.
    delete args.scenario;
    delete args.revision;
  }
  const tag = new Headers(init.headers).get("if-match");
  if (tag) set(args,"etag",tag);
  const selection: Json = {};
  const filters: Json = {};
  const typed: Json = {};
  const down: string[] = [];
  for (const [k,v] of fields) {
    if (k === "against") {
      if (call.against) return invalid();
      if (["getImpact","blastRadius"].includes(operation)) set(args,"against",v);
      else call.against = v;
    } else if (k === "down") down.push(v);
    else if (table) {
      if (k === "sort" || k === "columns") set(selection,k,v.split(","));
      else if (k === "limit") set(selection,k,count(v));
      else if (k === "cursor") set(selection,k,v);
      else if (k === "format" && operation === "exportTable") set(args,k,v);
      else if (operation === "topTable" && k === "count") set(args,k,count(v));
      else if (operation === "topTable" && k === "ascending" && /^(true|false)$/.test(v)) set(args,k,v === "true");
      else if (["topTable","lpmTable"].includes(operation) && ["address","column"].includes(k)) set(args,k,v);
      else if (k.includes(".")) set(typed,k,v);
      else set(filters,k,v.split(","));
    } else if (["offset","limit","min","hops","before","reply_of"].includes(k)) set(args,k,count(v));
    else if (k === "source_lines" && /^(true|false)$/.test(v)) set(args,k,v === "true");
    else if (operation === "getTopology" && ["device","claim","layer","protocol","family"].includes(k))
      set(args, ["protocol","family"].includes(k) ? k : k + "s",v.split(","));
    else if (operation === "getImpact" && k === "suite") set(args,"suites",v.split(","));
    else set(args,k,v);
  }
  if (down.length && !args.reference) set(args,"down",down);
  if (Object.keys(filters).length) selection.filters = filters;
  if (Object.keys(typed).length) selection.typed = typed;
  if (operation === "exportTable") set(args,"selection",selection);
  else Object.assign(args,selection);
  if (operation.startsWith("export") || (operation === "getTopology" && args.format)) {
    set(args,"transfer",{ destination:"terminal", retention_seconds:0, purpose:"Interactive review in the signed-in browser" });
  }
  if (inventory && method !== "GET") {
    const version = recall<number>("inventoryVersion");
    if (version === undefined) return unavailable();
    set(args,"version",version);
    if (operation === "replacePin") {
      for (const [k,v] of Object.entries(body)) set(args,k,v);
    } else if (method === "PUT") {
      if (operation === "putCredential") {
        const { secret, ...record } = body;
        set(args,"secret",secret);
        set(args,"value",record);
      } else set(args,"value",body);
    }
  }
  if (github && method !== "GET") {
    const versions = recall<Record<string, number>>("gitVersions");
    if (!versions) return unavailable();
    set(args,"revision",versions[String(args.name)] ?? 0);
    if (method === "PUT") set(args,"value",body);
  }
  if (dispatch.has(operation)) set(args,"idempotency_key",nonce());
  return call;
}

export async function send(path: string, init: RequestInit = {}): Promise<Response> {
  const id = stamp();
  const call = operation(path,init);
  if (call.operation === "getConfigText" || signed.has(call.operation)) {
    const unmask = call.operation === "getConfigText";
    const preparation: Call = unmask ? { ...call, operation:"prepareUnmask" }
      : { operation:"prepareApproval", arguments:{ request:call } };
    const { target } = await (await invoke(preparation)).json();
    if (typeof target !== "string" || !/^[0-9a-f]{64}$/.test(target)) return unavailable();
    current(id);
    await access({ operation:unmask ? "unmask" : "approve", target });
    current(id);
  }
  const reply = await invoke(call);
  if (call.operation === "getInventory" || call.operation === "listGithubSources" || (path.startsWith("/v1/inventory/") && init.method && init.method !== "GET")) {
    const value = await reply.clone().json();
    current(id);
    if (Number.isSafeInteger(value.version)) keep("inventoryVersion",value.version);
    if (Array.isArray(value.sources)) keep("gitVersions",Object.fromEntries(value.sources.map((row:Json) => [row.slug,row.revision])));
  }
  return reply;
}
