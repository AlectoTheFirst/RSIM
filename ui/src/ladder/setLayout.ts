// The layout of the answer of a set query: one row for each part, with the
// fields in which the part differs from the query, its outcome and the
// tunnel of an outer packet. No drawing code.
import type { Answer, Branch, FieldValue, Header, PacketSet, TraceStep } from "../api/types";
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

/** The fields in which the packets of a part differ from the packets of the query, with the values of the part. */
export function partFields(query: PacketSet, part: PacketSet): [string, string][] {
  const q = headerValues(query, true);
  return [...headerValues(part, true)].filter(([k, v]) => q.get(k) !== v);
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
  const last = b.steps[b.steps.length - 1];
  if (!last || !encapsulated(last.output.members.length ? last.output : last.input)) return null;
  let at: TraceStep | undefined;
  for (let i = b.steps.length - 1; i >= 0 && !at; i--) {
    const s = b.steps[i]!;
    if (depth(s.output) > depth(s.input)) at = s;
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
  /** Raw forward indices in a serialized forwarding group. */
  branches?: number[];
  packets?: PacketSet;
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
    members: indices ? memberFields(a.input, b.packets) : undefined,
  }));
}

function memberFields(input: PacketSet, packets: PacketSet) {
  if (packets.members.length < 2) return undefined;
  const query = headerValues(input, true);
  return packets.members.map((member) =>
    [...headerValues({ members: [member] }, true)].filter(([k, v]) => query.get(k) !== v),
  );
}

export function partList(a: Answer): PartRow[] {
  const groups = forwardingGroups(a);
  if (!groups.length) return rawParts(a);
  const byIndex = new Map(a.branches.map((b) => [b.index, b]));
  return groups.map(({ packets, branches, tunnels }) => {
    const branch = branches[0]!;
    const outcome = outcomeOf(byIndex.get(branch)!);
    return {
      ...outcome, branch, branches, packets,
      fields: partFields(a.input, packets),
      members: memberFields(a.input, packets),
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
    verdict: result.verdict,
    packets,
  })).filter((row) => filter === null || row.kind === filter);
}

export function recentOutcome(a: Answer): string {
  const words = (answer: Answer) => resultRows(answer).map(({ kind, verdict }) =>
    [kind.replaceAll("_", " "), verdict?.reason?.code].filter(Boolean).join(" "),
  );
  const forward = [...new Set(words(a))].join(", ");
  const replies = [...new Set(a.replies.flatMap((r) => r.answer ? words(r.answer) : []))];
  return replies.length ? `${forward}, reply ${replies.join(", ")}` : forward;
}

export function listing(a: Answer): string {
  if (a.branches_overflow) return `${a.branches.length} listed, total unavailable`;
  return a.branches_cut ? `${a.branches_cut.listed} of ${a.branches_cut.total} listed` : String(a.branches.length);
}
