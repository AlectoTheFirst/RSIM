// The layout of the answer of a set query: one row for each part, with the
// fields in which the part differs from the query, its outcome and the
// tunnel of an outer packet. No drawing code.
import type { Answer, Branch, FieldValue, Header, PacketSet, TraceStep, Verdict } from "../api/types";
import { compactPath, lastStep } from "../api/compact";
import { parseIp } from "../page/fields";
import { type DecidingStep, decidingStep, destinationOf, fieldText, functionLabel, headerField, headerFieldKeys } from "./layout";

/** The header fields of a packet that are no field values. */
const NOT_FIELDS = new Set(["encap", "inner"]);

/** The name of a header field in the UI: the protocol number shows as the transport. */
function fieldName(k: string): string {
  return k === "network.iana_number" ? "network.transport" : k;
}

/**
 * The value of each header field over the members of a set, in the order
 * of the header: the values of the members, each once, joined by " or ".
 * With `tpid`, a tag with a VLAN id and no TPID member has the TPID 0x8100.
 */
export function headerValues(ps: PacketSet, tpid = false): Map<string, string> {
  const texts = new Map<string, string[]>();
  for (const m of ps.members) {
    const h = m.original;
    const field = { original: h, current: h };
    for (const k of tpid ? headerFieldKeys(h) : Object.keys(h)) {
      if (NOT_FIELDS.has(k)) continue;
      const v: FieldValue | null = tpid ? headerField(field, k) : (h as unknown as Record<string, FieldValue>)[k]!;
      if (v === null) continue;
      const name = fieldName(k);
      const t = fieldText(v, name).text;
      const list = texts.get(name) ?? [];
      if (!list.includes(t)) list.push(t);
      texts.set(name, list);
    }
  }
  return new Map([...texts].map(([k, v]) => [k, v.join(" or ")]));
}

/** A separate label per member keeps the combinations of varying fields. */
export function pairedFields(ps: PacketSet, query?: PacketSet): [string, string][] | null {
  if (ps.members.length < 2) return null;
  const rows = ps.members.map((m) => headerValues({ members: [m] }, true));
  const names = [...new Set(rows.flatMap((row) => [...row.keys()]))];
  const varying = names.filter((k) => rows.some((row) => row.get(k) !== rows[0]!.get(k)));
  if (varying.length < 2) return null;
  if (query) {
    const signatures = (items: Map<string, string>[]) =>
      new Set(items.map((row) => JSON.stringify(varying.map((k) => row.get(k)))));
    const before = signatures(query.members.map((m) => headerValues({ members: [m] }, true)));
    const after = signatures(rows);
    if (before.size === after.size && [...after].every((v) => before.has(v))) return null;
  }
  return rows.map((row, i) => [`member ${i + 1}`, varying.map((k) => `${k}=${row.get(k) ?? "absent"}`).join(", ")]);
}

/** The fields in which the packets of a part differ from the packets of the query, with the values of the part. */
export function partFields(query: PacketSet, part: PacketSet): [string, string][] {
  const q = headerValues(query, true);
  const paired = pairedFields(part, query);
  if (!paired) return [...headerValues(part, true)].filter(([k, v]) => q.get(k) !== v);
  const rows = part.members.map((m) => headerValues({ members: [m] }, true));
  const common = [...rows[0]!].filter(([k, v]) => q.get(k) !== v && rows.every((r) => r.get(k) === v));
  return [...common, ...paired];
}

/** The names of the encapsulation kinds. */
const ENCAP_NAMES: Record<string, string> = { wireguard: "WireGuard", vxlan: "VXLAN", gre: "GRE", mpls: "MPLS", vcmp: "VCMP" };

function encapOf(h: Header): Header["encap"] {
  return h.encap ?? [];
}

function encapsulated(ps: PacketSet): boolean {
  return ps.members.some((m) => encapOf(m.current).length > 0);
}

/** The largest number of encapsulation headers of a member. */
function depth(ps: PacketSet): number {
  return Math.max(0, ...ps.members.map((m) => encapOf(m.current).length));
}

/**
 * The tunnel of the outer packet at the end of a branch: the encapsulation
 * kind and the name of the function of the last step that adds a header,
 * or the VNI of a VXLAN header. Null for a branch that ends with no
 * encapsulation.
 */
export function tunnelOf(b: Branch): string | null {
  const last = lastStep(b);
  if (!last || !encapsulated(last.output.members.length ? last.output : last.input)) return null;
  let at: TraceStep | undefined;
  const compact = compactPath(b);
  if (compact) {
    if (compact.tunnel >= 0) at = compact.at(compact.tunnel);
  } else {
    for (let i = b.steps.length - 1; i >= 0 && !at; i--) {
      const s = b.steps[i]!;
      if (depth(s.output) > depth(s.input)) at = s;
    }
  }
  if (!at) return null;
  const e = at.output.members.map((m) => encapOf(m.current)[0]).find((x) => x !== undefined)!;
  const kind = ENCAP_NAMES[e.kind] ?? e.kind;
  if (e.vni && typeof e.vni !== "string" && "known" in e.vni) return `${kind} ${e.vni.known}`;
  const fn = functionLabel(at);
  return `${kind} ${fn.slice(fn.lastIndexOf("/") + 1)}`;
}

/** One part of a set answer. */
export interface PartRow {
  /** The index of the branch of the part. */
  branch: number;
  /** Original forward branch indices in this group. */
  branches?: number[];
  packets?: PacketSet;
  sourceCount?: number;
  policy?: string;
  members?: [string, string][][];
  /** The fields in which the part differs from the query, with the values of the part. */
  fields: [string, string][];
  kind: string;
  /** The exit or the destination, or null. */
  place: string | null;
  /** The step that decides a part that does not deliver. */
  at: DecidingStep | null;
  /** The reason of a Drop or an Unknown. */
  reason: string | null;
  /** The tunnel of an outer packet that exits or is delivered. */
  tunnel: string | null;
}

/** The outcome of a branch: its place, its deciding step, its reason and its tunnel. */
export function outcomeOf(b: Branch): Omit<PartRow, "branch" | "fields"> {
  const v = b.verdict;
  const ends = v.kind === "exit" || v.kind === "deliver";
  return {
    kind: v.kind,
    place: v.kind === "exit" ? (v.reason?.detail ?? null) : v.kind === "deliver" ? destinationOf(v) : null,
    at: decidingStep(b),
    reason: ends ? null : (v.reason?.detail ?? null),
    tunnel: ends ? tunnelOf(b) : null,
  };
}

/** Only use a complete partition of the raw branch indices. */
export function forwardingGroups(a: Answer) {
  const groups = a.forwarding_groups;
  if (a.mode !== "set" || a.branches_cut || a.branches_overflow || !groups?.length) return [];
  const remaining = new Set(a.branches.map((b) => b.index));
  for (const g of groups) {
    if (!g.packets.members.length || !g.branches.length || !g.branches.every((i) => remaining.delete(i))) return [];
  }
  return remaining.size ? [] : groups;
}

/** The raw paths of one forwarding group, or the complete listing. */
export function rawParts(a: Answer, indices?: number[]): PartRow[] {
  const selected = indices ? new Set(indices) : null;
  return a.branches.filter((b) => !selected || selected.has(b.index)).map((b) => ({
    branch: b.index, fields: partFields(a.input, b.packets), ...outcomeOf(b),
    members: memberFields(a.input, b.packets),
    policy: permitDetail(b),
  }));
}

function memberFields(input: PacketSet, packets: PacketSet) {
  if (packets.members.length < 2) return undefined;
  const query = headerValues(input, true);
  return packets.members.map((member) =>
    [...headerValues({ members: [member] }, true)].filter(([k, v]) => query.get(k) !== v),
  );
}

/** Half-open intervals also represent the upper bound of the last IPv4 address. */
type Range = [number, number];

function union(ranges: Range[]): Range[] {
  const out: Range[] = [];
  for (const [lo, hi] of ranges.sort(([a], [b]) => a - b)) {
    const last = out.at(-1);
    if (last && lo <= last[1]) last[1] = Math.max(last[1], hi);
    else out.push([lo, hi]);
  }
  return out;
}

function sourceRanges(ps: PacketSet, field: "source.ip" | "destination.ip" = "source.ip"): Range[] | null {
  const ranges: Range[] = [];
  for (const { original } of ps.members) {
    const source = original[field];
    if (typeof source === "string" || "translated" in source) return null;
    const values = "known" in source ? [source.known] : source.in;
    if (!values.length) return null;
    for (const value of values) {
      if (typeof value !== "string") return null;
      const [address, prefix = "32", extra] = value.split("/");
      if (extra !== undefined || !/^(0|[1-9]\d?)$/.test(prefix) || Number(prefix) > 32) return null;
      if ("known" in source && prefix !== "32") return null;
      const ip = parseIp(address!);
      if (ip?.width !== 32) return null;
      const lo = Number(ip.bits);
      const size = 2 ** (32 - Number(prefix));
      if (lo % size !== 0) return null;
      ranges.push([lo, lo + size]);
    }
  }
  return ranges.length ? union(ranges) : null;
}

function addressCount(ranges: Range[]): number {
  return ranges.reduce((n, [lo, hi]) => n + (hi - lo), 0);
}

function ipv4(n: number): string {
  return [24, 16, 8, 0].map((shift) => (n >>> shift) & 255).join(".");
}

function rangeText(ranges: Range[]): string {
  return ranges.map(([lo, hi]) => hi === lo + 1 ? ipv4(lo) : `${ipv4(lo)}-${ipv4(hi - 1)}`).join(", ");
}

function sources(query: Range[], ranges: Range[]): string {
  const text = rangeText(ranges);
  if (query.length !== 1) return text;
  const [lo, hi] = query[0]!;
  const size = hi - lo;
  const bits = Math.log2(size);
  if (!Number.isInteger(bits) || lo % size !== 0) return text;
  const gaps: Range[] = [];
  let next = lo;
  for (const [start, end] of ranges) {
    if (start > next) gaps.push([next, start]);
    next = end;
  }
  if (next < hi) gaps.push([next, hi]);
  const network = `${ipv4(lo)}/${32 - bits}`;
  if (ranges[0]![0] < lo || next > hi) return text;
  const except = gaps.length ? `${network} except ${rangeText(gaps)}` : network;
  return except.length < text.length ? except : text;
}

/** A union of sources replaces members only if every other original field agrees. */
function sameOtherFields(ps: PacketSet): boolean {
  const rest = ({ original }: PacketSet["members"][number]) => JSON.stringify({ ...original, "source.ip": undefined });
  const first = rest(ps.members[0]!);
  return ps.members.every((m) => rest(m) === first);
}

export function partList(a: Answer): PartRow[] {
  const groups = forwardingGroups(a);
  if (!groups.length) return rawParts(a);
  const byIndex = new Map(a.branches.map((b) => [b.index, b]));
  const query = sourceRanges(a.input);
  const domains = groups.map((g) => sourceRanges(g.packets));
  // Equal coverage and equal cardinality rule out overlap between forwarding groups.
  const all = domains.flatMap((domain) => domain ?? []);
  const partition = query && !domains.includes(null) && addressCount(all) === addressCount(query)
    && JSON.stringify(union(all)) === JSON.stringify(query);
  return groups.map(({ packets, branches, tunnels }, i) => {
    const branch = branches[0]!;
    const first = byIndex.get(branch)!;
    const outcome = outcomeOf(first);
    const policy = lastPolicy(first);
    const shared = policy?.reason.code === "permitted" && branches.every((index) => {
      const step = lastPolicy(byIndex.get(index)!);
      return step?.device === policy.device && step?.reason.code === "permitted" && step.reason.detail === policy.reason.detail;
    });
    const ranges = domains[i];
    const fields = partFields(a.input, packets);
    let sourceCount: number | undefined;
    if (partition && query && ranges && sameOtherFields(packets)) {
      sourceCount = addressCount(ranges);
      const field = fields.find(([k]) => k === "source.ip");
      const label = sources(query, ranges);
      if (field) field[1] = label;
      else fields.unshift(["source.ip", label]);
    }
    return {
      ...outcome, branch, branches, packets, fields, sourceCount,
      policy: shared ? policy.reason.detail : undefined,
      members: sourceCount === undefined ? memberFields(a.input, packets) : undefined,
      tunnel: outcome.tunnel ?? (tunnels.length ? tunnels.join(", ") : outcome.kind === "exit" ? "direct" : null),
    };
  });
}

/** The answer of one part: its branch with its replies, for the ladder of the part. */
export function partAnswer(a: Answer, branch: number): Answer {
  return {
    ...a,
    forwarding_groups: [],
    branches: a.branches.filter((b) => b.index === branch),
    replies: a.replies.filter((r) => r.forward_branch === branch),
  };
}

/** The domains of the summary stay separate from the listed branches. */
export function resultRows(a: Answer, filter: string | null = null) {
  return a.summary.map(({ result, packets }, index) => ({
    index,
    kind: result.verdict?.kind ?? result.verdict_kind ?? result.kind,
    outcomes: result.verdict_kinds?.join(" or "),
    verdict: result.verdict,
    packets,
  })).filter((row) => filter === null || row.kind === filter);
}

export function recentOutcome(a: Answer): string {
  const words = (answer: Answer) => resultRows(answer).map(({ kind, outcomes, verdict }) =>
    [kind.replaceAll("_", " "), outcomes && `(${outcomes})`, verdict?.reason?.code].filter(Boolean).join(" "),
  );
  const forward = [...new Set(words(a))].join(", ");
  const replies = [...new Set(a.replies.flatMap((r) => r.answer ? words(r.answer) : []))];
  return replies.length ? `${forward}, reply ${replies.join(", ")}` : forward;
}

export function listing(a: Answer): string {
  if (a.branches_overflow) return `${a.branches.length} listed, total unavailable`;
  return a.branches_cut ? `${a.branches_cut.listed} of ${a.branches_cut.total} listed` : String(a.branches.length);
}

/** Limit address lists in the summary. Expanded packets keep the exact prefixes. */
function scopeLabel(query: Range[], ranges: Range[]): string {
  const text = sources(query, ranges);
  return text.length > 64 ? addressCount(ranges) + " addresses" : text;
}

export function lastPolicy(b: Branch) {
  const compact = compactPath(b);
  if (compact) return compact.policy < 0 ? undefined : compact.at(compact.policy);
  for (let i = b.steps.length - 1; i >= 0; i--) {
    const s = b.steps[i]!;
    if (s.kind === "firewall_policy" || s.kind === "acl_match") return s;
  }
  return undefined;
}

function permitDetail(b: Branch) {
  const step = lastPolicy(b);
  return step?.reason.code === "permitted" ? step.reason.detail : undefined;
}

function verdictKey(v: Verdict): string {
  return JSON.stringify([v.kind, v.destination?.device, v.destination?.endpoint, v.reason?.code, v.reason?.detail]);
}

/** A policy belongs on a summary row only when all paths with that verdict agree. */
export function commonPermits(a: Answer) {
  const permits = new Map<string, string | null>();
  if (!a.branches_cut && !a.branches_overflow) {
    for (const b of a.branches) {
      if (b.verdict.kind !== "deliver" && b.verdict.kind !== "unknown") continue;
      const key = verdictKey(b.verdict);
      const step = lastPolicy(b);
      const permit = step?.reason.code === "permitted" ? [step.device, step.reason.detail].filter(Boolean).join(" ") : null;
      permits.set(key, permits.has(key) && permits.get(key) !== permit ? null : permit);
    }
  }
  return (v: Verdict) => permits.get(verdictKey(v));
}

export function unknownLabel(v: Verdict): string {
  const reason = v.reason;
  if (reason?.code === "unknown_attribute" && /^client .+ not placed:/.test(reason.detail)) return "Client placement unresolved";
  if (reason?.code === "incomplete_table" && /not in the (ARP|neighbour|ARP or neighbour) table/.test(reason.detail)) {
    return "Neighbour entry missing";
  }
  return reason?.detail || reason?.code.replaceAll("_", " ") || "No reason recorded";
}

/** Summary sets and paths can overlap. Keep evidence scoped to the listed paths of one direction. */
export function unresolvedPaths(a: Answer) {
  const groups = new Map<string, { detail: string; policy: string; paths: number[] }>();
  for (const b of a.branches) {
    if (b.verdict.kind !== "unknown") continue;
    const at = decidingStep(b)?.step;
    const reason = b.verdict.reason ?? at?.reason;
    const detail = reason?.detail || reason?.code.replaceAll("_", " ") || "No reason recorded";
    const step = lastPolicy(b);
    const policy = step ? [step.device, step.reason.detail].filter(Boolean).join(" ")
      : at?.kind === "ingress" && /(^|\/)unplaced\//.test(at.function) ? "Policy not evaluated" : "";
    const key = JSON.stringify([reason?.code, detail, policy, at?.device, at?.function]);
    const group = groups.get(key) ?? { detail, policy, paths: [] };
    group.paths.push(b.index + 1);
    groups.set(key, group);
  }
  return [...groups.values()];
}

type Axis = "source.ip" | "destination.ip";

/** Keep an exact address set for each distinct combination of the other fields.
 * Only factor the address out when every combination covers that same set. */
function factor(packets: PacketSet, axis: Axis) {
  const groups = new Map<string, PacketSet>();
  for (const m of packets.members) {
    if (m.original.inner || m.original.encap?.length) return null;
    const key = JSON.stringify({ ...m.original, [axis]: undefined });
    const set = groups.get(key) ?? { members: [] };
    set.members.push(m);
    groups.set(key, set);
  }
  let ranges: Range[] | undefined;
  for (const group of groups.values()) {
    const next = sourceRanges(group, axis);
    if (!next || (ranges && JSON.stringify(next) !== JSON.stringify(ranges))) return null;
    ranges = next;
  }
  return ranges && { ranges, keys: [...groups.keys()].sort() };
}

/** A search by address also finds a path whose original sources are prefixes. */
export function includesSource(packets: PacketSet, address: string): boolean {
  const ip = parseIp(address);
  if (!ip) return false;
  if (ip.width === 32) {
    const n = Number(ip.bits);
    return sourceRanges(packets)?.some(([lo, hi]) => lo <= n && n < hi) ?? false;
  }
  return packets.members.some(({ original }) => {
    const field = original["source.ip"];
    if (typeof field === "string" || "translated" in field) return false;
    return ("known" in field ? [field.known] : field.in).some((value) => {
      if (typeof value !== "string") return false;
      const [address, bits = "128"] = value.split("/");
      const network = parseIp(address!);
      if (network?.width !== ip.width || !/^\d+$/.test(bits) || +bits > ip.width) return false;
      return (ip.bits ^ network.bits) >> BigInt(ip.width - +bits) === 0n;
    });
  });
}

/** Source, destination and service columns are independent only when the
 * packets are a product of the address sets and the exact service tuples. */
export function packetColumns(input: PacketSet, packets: PacketSet) {
  if (!packets.members.length) return null;
  const first = packets.members[0]!.original;
  const labels = new Map<Axis, string>();
  for (const axis of ["source.ip", "destination.ip"] as const) {
    const query = sourceRanges(input, axis);
    const domain = factor(packets, axis);
    if (domain && query) labels.set(axis, scopeLabel(query, domain.ranges));
    else {
      if (packets.members.some(({ original }) => original.inner || original.encap?.length ||
        JSON.stringify(original[axis]) !== JSON.stringify(first[axis]))) return null;
      const text = fieldText(first[axis], axis).text;
      if (text.length > 64) return null;
      labels.set(axis, text);
    }
  }
  const services = new Set<string>();
  const query = headerValues(input, true);
  const primary = new Set(["source.ip", "destination.ip", "network.transport", "destination.port", "tcp_flags"]);
  const seen = new Set<string>();
  for (const member of packets.members) {
    const { original } = member;
    const profile = JSON.stringify({ ...original, "source.ip": undefined, "destination.ip": undefined });
    if (seen.has(profile)) continue;
    seen.add(profile);
    const transport = fieldText(original["network.iana_number"], "network.transport").text;
    const port = fieldText(original["destination.port"], "destination.port").text;
    const flags = fieldText(original.tcp_flags, "tcp_flags").text;
    const service = [transport, port === "absent" ? "" : port, flags === "absent" ? "" : flags].filter(Boolean).join(" ");
    const other = [...headerValues({ members: [member] }, true)]
      .filter(([name, value]) => !primary.has(name) && query.get(name) !== value)
      .map(([name, value]) => name + " " + value);
    services.add([service, ...other].join(", "));
  }
  return { source: labels.get("source.ip")!, destination: labels.get("destination.ip")!, service: [...services].join(" or ") };
}

/** Use the shorter summary representation only for an exact match of the original packets. */
export function decisionCoverage(answer: Answer, part: PartRow): PacketSet | undefined {
  const branch = answer.branches.find((b) => b.index === part.branch);
  const packets = part.packets ?? branch?.packets;
  if (!branch || !packets || answer.branches_cut || answer.branches_overflow) return packets;
  const coverage = factor(packets, "source.ip");
  if (!coverage) return packets;
  const signature = JSON.stringify(coverage);
  for (const row of answer.summary) {
    if (row.result.verdict && verdictKey(row.result.verdict) === verdictKey(branch.verdict)
      && JSON.stringify(factor(row.packets, "source.ip")) === signature) return row.packets;
  }
  return packets;
}

/** Combine one address axis only when every other original field agrees. */
export function packetScope(input: PacketSet, packets: PacketSet): string {
  if (!packets.members.length) return "No packet details";
  if (packets.members.some((m) => m.original.inner || m.original.encap?.length)) return "Inspect encapsulated packets";
  const values = headerValues(packets, true);
  for (const key of ["source.ip", "destination.ip"] as const) {
    const rest = packets.members.map(({ original }) => JSON.stringify({ ...original, [key]: undefined }));
    if (!rest.every((r) => r === rest[0])) continue;
    const ranges = sourceRanges(packets, key);
    const query = sourceRanges(input, key);
    if (!ranges || !query) continue;
    values.set(key, scopeLabel(query, ranges));
    const other = key === "source.ip" ? "destination.ip" : "source.ip";
    const otherRanges = sourceRanges(packets, other);
    const otherQuery = sourceRanges(input, other);
    if (otherRanges && otherQuery) values.set(other, scopeLabel(otherQuery, otherRanges));
    const extra = partFields(input, { members: [packets.members[0]!] })
      .filter(([name]) => name !== "source.ip" && name !== "destination.ip")
      .map(([name, value]) => name + " " + value);
    return [values.get("source.ip") + " to " + values.get("destination.ip"), ...extra].join(", ");
  }
  if (packets.members.length === 1) {
    const fields = partFields(input, packets);
    return fields.length ? fields.map(([k, v]) => k + " " + v).join(", ") : "All queried packets";
  }
  const cols = packetColumns(input, packets);
  if (cols) return cols.source + " to " + cols.destination + ", " + cols.service;
  return packets.members.length + " original packet sets";
}

/** Branch groups describe listed paths only. The engine summary remains authoritative. */
export function decisionParts(a: Answer): PartRow[] {
  if (forwardingGroups(a).length) return partList(a);
  if (a.branches_cut || a.branches_overflow) return rawParts(a);
  const groups = new Map<string, PartRow>();
  const compactGroups: PartRow[] = [];
  const query = sourceRanges(a.input);
  for (const b of a.branches) {
    const compact = query && factor(b.packets, "source.ip");
    const p = { ...outcomeOf(b), branch: b.index, fields: [], policy: permitDetail(b) };
    if (!compact) {
      groups.set(String(b.index), { ...p, branches: [b.index], packets: b.packets });
      continue;
    }
    // A later permit must not hide a different earlier ACL or translation.
    const path = compactPath(b);
    const relevant = path ? (path.policySteps ?? []).map(path.at)
      : b.steps.filter((s) => s.kind === "firewall_policy" || s.kind === "acl_match"
        || s.kind === "source_nat" || s.kind === "destination_nat" || s.assumption);
    const decisions = relevant.map((s) => [s.kind, s.device, s.function, s.reason, s.assumption]);
    const key = JSON.stringify([b.verdict, p.at?.step.device, p.at?.step.function, p.tunnel, decisions, compact.keys]);
    let group = groups.get(key);
    if (!group) {
      group = { ...p, branches: [], packets: { members: [] } };
      groups.set(key, group);
      compactGroups.push(group);
    }
    group.branches!.push(b.index);
    group.packets!.members.push(...b.packets.members);
  }
  for (const group of compactGroups) {
    const packets = group.packets!;
    group.fields = [["", packetScope(a.input, packets)]];
    group.members = undefined;
  }
  return [...groups.values()];
}

export function outcomeHeadline(answer: Answer): string {
  const kinds = new Set(resultRows(answer).map((row) => row.kind));
  if (answer.branches_cut || answer.branches_overflow) return "Partial path listing";
  if (kinds.has("depends_on_path")) return kinds.size === 1 ? "Depends on path" : "Some outcomes depend on the path";
  if (kinds.size === 1 && kinds.has("drop")) return "All packets dropped";
  if (kinds.size === 1 && kinds.has("deliver")) return "All packets delivered";
  if (kinds.size === 1 && kinds.has("exit")) return "All packets exit the modelled network";
  if (kinds.size === 2 && kinds.has("drop") && kinds.has("deliver")) return "Some packets delivered, others dropped";
  if (kinds.size > 1 && kinds.has("unknown")) return "Some packets unresolved";
  return kinds.size > 1 ? "Multiple outcomes" : "Outcome unresolved";
}
