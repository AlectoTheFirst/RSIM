// The query of the query bar: its fields, its request body, and its forms
// as an rsim command and as an MCP tool call.
import { isSnapshot } from "./url";
import { flagNamesOf } from "./tcpFlags";
import { type Mode, QUERY_FIELDS, type QueryField, kindOf, queryMode, takes } from "./fields";

export { type Mode, QUERY_FIELDS, type QueryField, queryMode } from "./fields";
export type Fields = Partial<Record<QueryField, string>>;

/** The explicit fields in query bar order. */
export function stated(f: Fields, mode: Mode = "path"): [QueryField, string][] {
  return QUERY_FIELDS.map((k) => [k, (f[k] ?? "").trim()] as [QueryField, string]).filter(
    ([k, v]) => v !== "" && takes(mode, k),
  );
}

/**
 * The JSON value of a field. A path query takes a number for a number
 * field and for an ICMP type number, and a list for the TCP flags; both
 * query types take true or false for the reply. Each other value is its text.
 */
export function jsonValue(mode: Mode, k: QueryField, v: string): string | number | boolean | string[] {
  const kind = kindOf(k);
  if (kind === "boolean" && (v === "true" || v === "false")) return v === "true";
  if (mode === "set" && k !== "reply_tcp_flags") return v;
  if ((kind === "number" || kind === "icmp") && /^\d+$/.test(v)) return Number(v);
  if (kind === "flags") return flagNames(v);
  return v;
}

/** The TCP flags of one packet: the names that + joins. */
function flagNames(v: string): string[] {
  if (v === "0") return [];
  return v.split("+").map((x) => x.trim());
}

/**
 * The flags of a command for the stated fields. A reply that is false is
 * the flag --no-reply, and the TCP flags of a path query are a comma list
 * with no spaces.
 */
function commandArgs(mode: Mode, f: Fields): string[] {
  return stated(f, mode).flatMap(([k, v]) => {
    const kind = kindOf(k);
    if (kind === "boolean" && (v === "true" || v === "false")) return v === "false" ? [`--no-${k}`] : [];
    if (kind === "flags" && (mode === "path" || k === "reply_tcp_flags")) return [`--${k}`, shellWord(flagNames(v).join(",") || "0")];
    return [`--${k}`, shellWord(v)];
  });
}

/** The pairs of fields that "Swap source and destination" exchanges. */
const SWAPS: [QueryField, QueryField][] = [
  ["source.ip", "destination.ip"],
  ["source.port", "destination.port"],
  ["source.mac", "destination.mac"],
];

/** The fields after a swap of each source field with its destination field. */
export function swapped(f: Fields): Fields {
  const out: Fields = { ...f };
  for (const [a, b] of SWAPS) {
    const va = f[a];
    const vb = f[b];
    if (vb === undefined) delete out[a];
    else out[a] = vb;
    if (va === undefined) delete out[b];
    else out[b] = va;
  }
  return out;
}

/** Only TCP packets with a transport header can have flags. */
export function showTcpFlags(f: Fields): boolean {
  const protocol = f["network.transport"]?.trim() || f["network.iana_number"]?.trim();
  return (protocol?.toLowerCase() === "tcp" || protocol === "6") && !f.fragment?.split(",").some((x) => x.trim() === "later");
}

/** The effective value of an empty field in the query bar. */
export function connectionPlaceholder(f: Fields, key: QueryField): string | undefined {
  if (!hasDefaults(f)) return undefined;
  const protocol = (f["network.transport"]?.trim() || f["network.iana_number"]?.trim() || "").toLowerCase();
  if (key === "dscp" || key === "ecn") return "0";
  if (key === "fragment") return "unfragmented";
  if (key === "network.vlan.id" && !f.l2_priority && !f["network.vlan.tpid"]) return "untagged";
  if (key === "network.vlan.tpid" && f["network.vlan.id"]) return f["network.inner.vlan.id"] ? "0x88a8" : "0x8100";
  if (f.fragment?.trim() === "later") return undefined;
  if (key === "source.port" && ["tcp", "6", "udp", "17"].includes(protocol)) return "49152-65535";
  if (key === "tcp_flags" && showTcpFlags(f)) return "syn";
  if (["icmp", "1", "icmpv6", "58"].includes(protocol)) {
    if (key === "icmp_type") return "echo-request";
    if (key === "icmp_code") return "0";
  }
  return undefined;
}

/** Trace starts a TCP connection unless the query selects other flags. */
export function traceFields(f: Fields): Fields {
  if (f.tcp_flags?.trim() === "any") return { ...f, tcp_flags: "0-255" };
  return !f.tcp_flags?.trim() && connectionPlaceholder(f, "tcp_flags") ? { ...f, tcp_flags: "syn" } : f;
}

/** Set answers encode flag names as decimal masks. Preserve the query mode on replay. */
export function traceEcho(echo: Record<string, unknown>): Fields {
  const f = fieldsOf(echo);
  const value = f.tcp_flags;
  if (value === "0-255") return { ...f, tcp_flags: "any" };
  if (value && queryMode({ ...f, tcp_flags: "" }) === "set") {
    f.tcp_flags = value.split(",").map((v) => /^\d+$/.test(v) ? flagNamesOf(Number(v)).join("+") || v : v).join(",");
  }
  if (f.tcp_flags === "syn" && hasDefaults(f) && showTcpFlags(f)) delete f.tcp_flags;
  return f;
}

/** The body of `POST /v1/twins/{twin}/queries`, of the query type that the values give. */
export function requestBody(f: Fields): Record<string, unknown> {
  const mode = queryMode(f);
  const body: Record<string, unknown> = mode === "set" ? { mode: "set" } : {};
  for (const [k, v] of stated(f, mode)) body[k] = jsonValue(mode, k, v);
  return body;
}

export function hasDefaults(f: Fields): boolean {
  return f.unstated?.trim() !== "all";
}

export function unstatedLabel(defaults: boolean): string {
  return defaults ? "Connection" : "All values";
}

export function toggleDefaults(f: Fields): Fields {
  return { ...f, unstated: hasDefaults(f) ? "all" : "defaults" };
}

/**
 * The defaults that a path query of the bar takes with `unstated`
 * `defaults`, in the words and the order of the note of the answer. A
 * default applies to an unstated field whose header the packet has.
 */
export function defaultsOf(f: Fields): string[] {
  const v = (k: QueryField) => (f[k] ?? "").trim();
  const t = v("network.transport").toLowerCase();
  const n = v("network.iana_number");
  const is = (name: string, num: string) => t === name || t === num || (t === "" && n === num);
  const transport = v("fragment") !== "later";
  const out: string[] = [];
  if (!v("dscp")) out.push("dscp 0");
  if (!v("ecn")) out.push("ecn 0");
  if (!v("network.vlan.id")) out.push("no VLAN");
  else if (v("network.inner.vlan.id") && !v("network.vlan.tpid")) out.push("network.vlan.tpid 0x88a8");
  if (transport && is("tcp", "6") && !v("tcp_flags")) out.push("tcp syn");
  if (transport && (is("icmp", "1") || is("icmpv6", "58"))) {
    if (!v("icmp_type")) out.push("icmp_type echo-request");
    if (!v("icmp_code")) out.push("icmp_code 0");
  }
  if (transport && (is("tcp", "6") || is("udp", "17")) && !v("source.port")) out.push("source.port 49152-65535");
  return out;
}

/** The query echo of the fields of the bar: each field with its value or null, with no `unstated`. */
export function echoOfFields(f: Fields): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of QUERY_FIELDS) if (k !== "unstated") out[k] = (f[k] ?? "").trim() || null;
  return out;
}

/** The topology argument of the CLI and of the MCP tools for a twin. */
export function topologyOf(_twin: string): string {
  return "store";
}

/** A shell word, quoted when it has a character that the shell reads. */
export function shellWord(s: string): string {
  return /^[A-Za-z0-9_./:,@%+=-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
}

/** The topology argument of an rsim command for a twin. */
export function cliTopology(_twin: string): string {
  return "store:<data folder>";
}

/** The query as an rsim command. */
export function rsimCommand(mode: Mode, twin: string, f: Fields, down: readonly string[] = []): string {
  const layers = down.flatMap((d) => ["--down", shellWord(d)]);
  return ["rsim", mode, cliTopology(twin), ...commandArgs(mode, f), ...layers].join(" ");
}

/** The command that explains one trace step of the query. */
export function explainCommand(
  mode: Mode,
  twin: string,
  f: Fields,
  branch: number,
  step: number,
  replyOf: number | null,
  down: readonly string[] = [],
): string {
  const verb = mode === "set" ? "explain-set" : "explain";
  const args = commandArgs(mode, f);
  const at = ["--branch", String(branch), "--step", String(step)];
  if (replyOf !== null) at.push("--reply-of", String(replyOf));
  const layers = down.flatMap((d) => ["--down", shellWord(d)]);
  return ["rsim", verb, cliTopology(twin), ...args, ...at, ...layers].join(" ");
}

/** The CLI store argument selects the newest snapshot. */
export function explainReplay(...args: Parameters<typeof explainCommand>): string {
  const twin = args[1].replace(/[\r\n]/g, " ");
  const command = explainCommand(...args);
  return twin && twin !== "store"
    ? `# Trace on ${twin}. This command uses the latest snapshot without named scenario edits.\n${command}`
    : command;
}

/** The query as an MCP tool call. */
export function mcpCall(mode: Mode, twin: string, f: Fields): string {
  const args: Record<string, unknown> = { topology: topologyOf(twin) };
  for (const [k, v] of stated(f, mode)) args[k] = jsonValue(mode, k, v);
  return JSON.stringify({ name: mode === "set" ? "set_query" : "path_query", arguments: args });
}

/**
 * The fields of the query bar from the query of an answer. The echo of a
 * path query gives the protocol number with each protocol name; the field
 * of the number stays empty when the name is there. The TCP flags of a path
 * query are the flags of one packet, joined by +.
 */
export function fieldsOf(echo: Record<string, unknown>): Fields {
  const out: Fields = {};
  for (const k of QUERY_FIELDS) {
    const v = echo[k];
    if (v === null || v === undefined) continue;
    if (k === "network.iana_number" && typeof v === "number" && echo["network.transport"] != null) continue;
    if (kindOf(k) === "flags" && Array.isArray(v) && v.length === 0) {
      out[k] = "0";
      continue;
    }
    out[k] = Array.isArray(v) ? v.map(String).join(kindOf(k) === "flags" ? "+" : ",") : String(v);
  }
  return out;
}

/** A request stays current through its POST and GET until another request or snapshot replaces it. */
export class TraceRequests {
  private pending: { twin: string } | null = null;
  private generation = 0;

  /** A delayed draft read may apply only within the selection that started it. */
  selection() {
    const generation = this.generation;
    return () => this.generation === generation;
  }

  start(twin: string) {
    const request = { twin };
    this.pending = request;
    return () => this.pending === request;
  }

  cancel() {
    this.generation++;
    this.pending = null;
  }

  switchTo(twin: string, live = false) {
    if (!this.pending || keepTrace(this.pending.twin, twin, live)) return false;
    if (this.pending.twin === "store" && live && isSnapshot(twin)) return false;
    this.cancel();
    return true;
  }
}

/** Only automatic live snapshot changes can carry a trace between twins. */
export function keepTrace(previous: string, next: string, live: boolean): boolean {
  return previous === next || (live && isSnapshot(previous) && isSnapshot(next));
}
