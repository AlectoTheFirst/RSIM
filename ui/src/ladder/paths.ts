// The paths of an answer: one item for each forward branch and each branch
// of a reply, the outcomes that occur with their counts, and the path strip
// of one path. No drawing code.
import { branchStep, compactPath, lastStep } from "../api/compact";
import type { Answer, Branch, PacketSet, TraceStep, Verdict } from "../api/types";
import {
  type DecidingStep,
  type Dir,
  type End,
  type PathRef,
  branchOf,
  decidingStep,
  devicesOf,
  endOf,
  endpointOf,
  keyShown,
  samePath,
  sourceEndpoints,
} from "./layout";
import { tunnelOf } from "./setLayout";

/** Keep a reply warning with its forward owner even when paths are filtered. */
export function aclChecks(answer: Answer) {
  return [
    ...(answer.acl_validation ?? []).map((check) => ({
      check,
      leg: check.unlisted_reply == null ? "Request" : "Unlisted reply " + check.unlisted_reply,
    })),
    ...answer.replies.flatMap((r) =>
      (r.answer?.acl_validation ?? []).map((check) => ({
        check,
        leg: "Reply of branch " + r.forward_branch,
      })),
    ),
  ];
}

/** One path of an answer. */
export interface PathItem {
  ref: PathRef;
  dir: Dir;
  /** The number of the path: from 1, and `<forward path>.<reply path>` for a path of a reply. */
  number: string;
  /** The devices in path order, each run of one device once. */
  devices: string[];
  verdict: Verdict;
  /** The step that decides a path that does not deliver. */
  at: DecidingStep | null;
  /** The tunnel of an outer packet that exits or is delivered. */
  tunnel: string | null;
  /** The session number of the reply of a reply path. */
  session: number | null;
}

/** Metadata of a dead-end L2 flood collapsed into one logical branch. */
export interface CollapsedFlood {
  branch: number;
  flood: string;
  device: string | null;
  ports: number;
  copies: number;
}

/** Result of collapsing L2 flood copies in an answer. */
export interface CollapsedAnswer {
  answer: Answer;
  /** Raw branches hidden by collapsing flood copies or bystander drops. */
  hiddenCopies: number;
  /** Total raw branches in flood groups that were collapsed. */
  floodBranchCount: number;
  /** Collapsed dead-end floods keyed by representative branch index. */
  floods: ReadonlyMap<number, CollapsedFlood>;
  /** Maps every raw branch index in a collapsed flood group to its representative branch index. */
  representativeOf: ReadonlyMap<number, number>;
}

const BYSTANDER_FLOOD_KINDS = new Set([
  "port_ingress",
  "port_egress",
  "mac_lookup",
  "flood",
  "bridge_domain_selection",
]);

function isBystanderFloodDrop(step: TraceStep): boolean {
  if (BYSTANDER_FLOOD_KINDS.has(step.kind)) return true;
  if (step.kind === "layer3_hand_off" && step.reason.detail === "destination MAC not a MAC of the router") {
    return true;
  }
  return false;
}

function meaningfulFloodDrops(group: readonly { fIdx: number; b: Branch }[]): { who: string; detail: string }[] {
  const seen = new Set<string>();
  const out: { who: string; detail: string }[] = [];
  for (const g of group) {
    if (g.b.verdict.kind !== "drop") continue;
    const last = lastStep(g.b);
    if (!last || isBystanderFloodDrop(last)) continue;
    const who = last.device ?? last.function;
    const detail = last.reason.detail;
    const key = `${who}\u0000${last.function}\u0000${last.reason.code}\u0000${detail}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ who, detail });
  }
  return out;
}

function floodSummaryDetail(ports: number, drops: readonly { who: string; detail: string }[]): string {
  const portWord = ports === 1 ? "port" : "ports";
  const base = `flooded across ${ports} ${portWord}`;
  if (drops.length === 0) return base;
  const notes = drops.map((d) => (d.detail ? `${d.who} dropped (${d.detail})` : `${d.who} dropped`));
  return `${base}, ${notes.join(", ")}`;
}

function floodVerdictRank(kind: string): number {
  if (kind === "deliver") return 3;
  if (kind === "unknown") return 2;
  if (kind === "exit") return 1;
  return 0;
}

/** Each serialized member is a product. Keep correlations between fields. */
function originals(ps: PacketSet): string {
  return JSON.stringify(ps.members.map((m) => m.original));
}

type Copy = { fIdx: number; b: Branch };

function completeFlood(group: Copy[]): boolean {
  const first = group[0]!;
  const step = branchStep(first.b, first.fIdx);
  const count = step.flood_copy!.count;
  if (group.length !== count || !step.input.members.length) return false;
  const domain = originals(step.input);
  const indices = new Set<number>();
  for (const { b, fIdx } of group) {
    const copy = branchStep(b, fIdx).flood_copy!;
    if (copy.count !== count || indices.has(copy.index) || originals(b.packets) !== domain) return false;
    indices.add(copy.index);
  }
  return true;
}

/** Intern equal steps for this answer alone. Distinct dictionary entries can
 * still represent the same packets, source spans and forwarding context. */
function floodKeys() {
  const seen = new WeakMap<object, number>();
  const values = new Map<string, number>();
  function token(value: object): number {
    const previous = seen.get(value);
    if (previous !== undefined) return previous;
    const valueKey = JSON.stringify(value);
    const id = values.get(valueKey) ?? values.size;
    values.set(valueKey, id);
    seen.set(value, id);
    return id;
  }
  return (b: Branch, at: number, step: TraceStep) => {
    let prefix = "";
    for (let i = 0; i < at; ++i) prefix += token(branchStep(b, i)) + ",";
    return JSON.stringify([prefix, step.device, step.function, step.flood_copy!.flood, step.alternative, token(step.input)]);
  };
}

/**
 * Collapses L2 flood copies in an answer under RSIM's flood precedence
 * (`drop < exit < unknown < deliver`). Single-port pass-through floods are
 * skipped so collapsing occurs at the first diverging flood step, and
 * distinct packet sets in set-query answers remain separate. Winning
 * `deliver` or `exit` copies stay as normal paths and hide bystander drops;
 * dead-end `unknown` or `drop` floods collapse to one logical branch stopping
 * at the diverging flood step while surfacing meaningful router or policy drops.
 */
export function collapseFloodAnswer(a: Answer): CollapsedAnswer {
  type Item = { kind: "single"; b: Branch } | { kind: "flood"; idx: number };
  const items: Item[] = [];
  const groupIdx = new Map<string, number>();
  const groups: Copy[][] = [];
  const keyOf = floodKeys();

  for (const b of a.branches) {
    const fIdx = compactPath(b)?.firstFlood ?? b.steps.findIndex((s) => s.flood_copy != null && s.flood_copy.count > 1);
    if (fIdx < 0 || a.branches_cut || a.branches_overflow) {
      items.push({ kind: "single", b });
      continue;
    }
    const floodStep = branchStep(b, fIdx);
    const key = keyOf(b, fIdx, floodStep);
    const existing = groupIdx.get(key);
    if (existing !== undefined) {
      groups[existing]!.push({ fIdx, b });
    } else {
      const idx = groups.length;
      groupIdx.set(key, idx);
      groups.push([{ fIdx, b }]);
      items.push({ kind: "flood", idx });
    }
  }

  const branches: Branch[] = [];
  const floods = new Map<number, CollapsedFlood>();
  const representativeOf = new Map<number, number>();
  let hiddenCopies = 0;
  let floodBranchCount = 0;

  for (const it of items) {
    if (it.kind === "single") {
      branches.push(it.b);
      continue;
    }
    const group = groups[it.idx]!;
    if (!completeFlood(group)) {
      for (const g of group) branches.push(g.b);
      continue;
    }
    const maxRank = group.reduce((m, g) => Math.max(m, floodVerdictRank(g.b.verdict.kind)), 0);
    if (maxRank === 3 || maxRank === 1) {
      const winners = group.filter((g) => floodVerdictRank(g.b.verdict.kind) === maxRank);
      for (const w of winners) branches.push(w.b);
      const dropped = group.length - winners.length;
      if (dropped > 0) {
        const rep = winners[0]!.b.index;
        for (const g of group) {
          if (floodVerdictRank(g.b.verdict.kind) !== maxRank) {
            representativeOf.set(g.b.index, rep);
          }
        }
        hiddenCopies += dropped;
        floodBranchCount += group.length;
      }
      continue;
    }
    const winner = group.find((g) => floodVerdictRank(g.b.verdict.kind) === maxRank) ?? group[0]!;
    const floodStep = branchStep(winner.b, winner.fIdx);
    const fc = floodStep.flood_copy!;
    const distinctPorts = new Set(group.map((g) => branchStep(g.b, g.fIdx).flood_copy!.port)).size;
    const ports = Math.max(fc.count, distinctPorts);
    const drops = meaningfulFloodDrops(group);
    const floodDetail = floodSummaryDetail(ports, drops);
    const meaningfulUnknown =
      winner.b.verdict.kind === "unknown"
        ? (group
            .map((g) => (g.b.verdict.kind === "unknown" ? g.b.verdict.reason : null))
            .find(
              (r) =>
                r != null &&
                r.code !== "no_link" &&
                !r.detail.startsWith("no known host"),
            ) ?? null)
        : null;
    const reasonCode = meaningfulUnknown?.code ?? winner.b.verdict.reason?.code ?? floodStep.reason.code;
    const detail = meaningfulUnknown ? `${meaningfulUnknown.detail} (${floodDetail})` : floodDetail;
    const collapsedStep: TraceStep = {
      ...floodStep,
      outcome: { kind: winner.b.verdict.kind, next: null, destination: null },
      reason: {
        code: reasonCode,
        detail,
      },
    };
    const collapsedBranch: Branch = {
      ...winner.b,
      verdict: {
        ...winner.b.verdict,
        reason: {
          code: reasonCode,
          detail,
        },
      },
      steps: [...winner.b.steps.slice(0, winner.fIdx), collapsedStep],
    };
    branches.push(collapsedBranch);
    for (const g of group) {
      representativeOf.set(g.b.index, collapsedBranch.index);
    }
    floods.set(collapsedBranch.index, {
      branch: collapsedBranch.index,
      flood: fc.flood,
      device: floodStep.device ?? null,
      ports,
      copies: group.length,
    });
    hiddenCopies += group.length - 1;
    floodBranchCount += group.length;
  }

  if (hiddenCopies) branches.sort((x, y) => x.index - y.index);
  return {
    answer: hiddenCopies > 0 ? { ...a, branches } : a,
    hiddenCopies,
    floodBranchCount,
    floods,
    representativeOf,
  };
}

function item(b: Branch, ref: PathRef, number: string, session: number | null = null): PathItem {
  const ends = b.verdict.kind === "exit" || b.verdict.kind === "deliver";
  return {
    ref,
    dir: ref.replyOf === null ? "forward" : "reply",
    number,
    devices: (compactPath(b)?.devices ?? devicesOf(b)).filter((d): d is string => d !== null),
    verdict: b.verdict,
    get at() { return decidingStep(b, ref); },
    get tunnel() { return ends ? tunnelOf(b) : null; },
    session,
  };
}

/** The session part of the reply fact of a path: `, session <n>`, or null for a path with no session. */
export function sessionText(p: PathItem): string | null {
  return p.session === null ? null : `, session ${p.session}`;
}

/** The forward paths of an answer, in the order of the answer. */
export function forwardPaths(a: Answer): PathItem[] {
  return a.branches.map((b) => item(b, { replyOf: null, branch: b.index }, String(b.index + 1)));
}

/** The paths of the reply of one forward path, or of each forward path with `fwd` null, in the order of the answer. */
export function replyPaths(a: Answer, fwd: number | null = null): PathItem[] {
  const out: PathItem[] = [];
  for (const r of a.replies) {
    if (fwd !== null && r.forward_branch !== fwd) continue;
    for (const b of r.answer?.branches ?? []) {
      out.push(item(b, { replyOf: r.forward_branch, branch: b.index }, `${r.forward_branch + 1}.${b.index + 1}`, r.session ?? null));
    }
  }
  return out;
}

/** The reply of a forward path: its paths, the reason why it did not run, no reply, or nothing to show. */
export type ReplyState =
  | { kind: "paths"; paths: PathItem[] }
  | { kind: "not_run"; reason: string }
  | { kind: "no_reply" }
  | { kind: "none" };

/**
 * The reply of forward path `fwd` of an answer whose query asks for the
 * reply when `asks`: its paths, or the reason why it did not run, or no
 * reply for a path that does not deliver.
 */
export function replyState(a: Answer, fwd: number, asks: boolean, listed?: PathItem[]): ReplyState {
  if (!asks) return { kind: "none" };
  const r = a.replies.find((x) => x.forward_branch === fwd);
  if (r && !r.ran) return { kind: "not_run", reason: r.not_run_reason ?? "not run" };
  const paths = listed ?? replyPaths(a, fwd);
  if (paths.length) return { kind: "paths", paths };
  const b = a.branches.find((x) => x.index === fwd);
  return b && b.verdict.kind !== "deliver" ? { kind: "no_reply" } : { kind: "none" };
}

const KIND_ORDER = ["deliver", "exit", "drop", "unknown"];

/**
 * The outcome kinds that occur in a list of paths, each with the number of
 * its paths, in the order deliver, exit, drop, unknown, then each other
 * kind in name order.
 */
export function tally(kinds: readonly string[]): [string, number][] {
  const n = new Map<string, number>();
  for (const k of kinds) n.set(k, (n.get(k) ?? 0) + 1);
  const rank = (k: string) => {
    const i = KIND_ORDER.indexOf(k);
    return i < 0 ? KIND_ORDER.length : i;
  };
  return [...n].sort((x, y) => rank(x[0]) - rank(y[0]) || (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
}

/** The paths with an outcome kind, or each path with no kind. */
export function withKind<T extends { verdict: { kind: string } }>(list: readonly T[], kind: string | null): T[] {
  return kind === null ? [...list] : list.filter((p) => p.verdict.kind === kind);
}

/** The index of a path in a list, or -1. */
export function pathIndex(list: readonly PathItem[], ref: PathRef): number {
  return list.findIndex((p) => samePath(p.ref, ref));
}

/**
 * The selected path of a list: `ref` when the list holds it, else the
 * first path of the list, else null.
 */
export function selectedPath(list: readonly PathItem[], ref: PathRef | null): PathRef | null {
  if (ref && pathIndex(list, ref) >= 0) return ref;
  return list[0]?.ref ?? null;
}

/** One place of the path strip: an endpoint with its address, or a device. */
export type StripNode = { kind: "endpoint"; name: string; address: string | null; end: boolean } | { kind: "device"; name: string; site: string | null };

/**
 * The site of a device of the twin: the site of the inventory device of
 * the same name, else of the store device of the twin device, else null.
 */
export function deviceSite(device: string, sites: ReadonlyMap<string, string>, storeDevices: ReadonlyMap<string, string>): string | null {
  const own = sites.get(device);
  if (own !== undefined) return own;
  const store = storeDevices.get(device);
  return store === undefined ? null : (sites.get(store) ?? null);
}

/** The path strip of a path: its places in path order and the outcome of its end. */
export interface Strip {
  nodes: StripNode[];
  end: End;
  /** Whether the path ends at an endpoint of the strip. */
  atEndpoint: boolean;
}

/** An endpoint node from its name and its address, or null when neither is known. */
function endpointNode(name: string | null, address: string | null, end: boolean): StripNode | null {
  if (name) return { kind: "endpoint", name, address: address && address !== name ? address : null, end };
  if (address) return { kind: "endpoint", name: address, address: null, end };
  return null;
}

/**
 * The path strip of a path: the source endpoint, each device of the path
 * in path order, and the endpoint that the path delivers to. The source of
 * a forward path is the endpoint to which its reply delivers, and the
 * source of a reply is the endpoint to which its forward path delivers;
 * the address of an endpoint is the address of the packets where they
 * enter and where they end, when the twin knows it. `siteOf` gives the
 * site of a device.
 */
export function stripOf(a: Answer, ref: PathRef, siteOf: (device: string) => string | null = () => null): Strip | null {
  const b = branchOf(a, ref);
  if (!b) return null;
  let start: string | null;
  if (ref.replyOf === null) start = sourceEndpoints(a).get(ref.branch) ?? null;
  else {
    const fwd = a.branches.find((x) => x.index === ref.replyOf);
    start = fwd ? endpointOf(fwd.verdict) : null;
  }
  const known = (s: { known: boolean; text: string } | null) => (s && s.known ? s.text : null);
  const nodes: StripNode[] = [];
  const entry = b.steps[0];
  const first = endpointNode(start, entry ? known(keyShown(entry.input, "source.ip")) : null, false);
  if (first) nodes.push(first);
  for (const d of devicesOf(b)) if (d !== null) nodes.push({ kind: "device", name: d, site: siteOf(d) });
  const endName = endpointOf(b.verdict);
  const last = b.steps[b.steps.length - 1];
  const destination = last ? known(keyShown(last.output.members.length ? last.output : last.input, "destination.ip")) : null;
  const tail = endName ? endpointNode(endName, destination, true) : null;
  if (tail) nodes.push(tail);
  return { nodes, end: endOf(b.verdict), atEndpoint: tail !== null };
}
