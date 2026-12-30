// Human-readable summary and flood-collapsed branch diff helpers for Trace Diff vs base.
import { lastStep } from "../api/compact";
import type { Answer, Branch, PacketSet } from "../api/types";
import { type BranchChange, summaryResultKind, summaryResultText } from "../whatif/model";

export type SummaryPart = Answer["summary"][number];
import { functionLabel } from "./layout";
import type { CollapsedAnswer } from "./paths";
import { partFields } from "./setLayout";

const COMPACT_VALUE_LIMIT = 3;

export interface DiffPartRow {
  side: "before" | "after";
  verdictKind: string;
  outcomeText: string;
  shortPackets: string;
  fullPackets: string;
  expandable: boolean;
}

export interface CollapsedDiffRow {
  change: string;
  branchIndex: number;
  beforeVerdict: string;
  afterVerdict: string;
  packets: string;
  detail: string;
  reply: string;
  floodCopies: number;
  raw: BranchChange;
}

export interface CollapsedDiffBranches {
  rows: CollapsedDiffRow[];
  rawCount: number;
  hiddenCopies: number;
}

function isIpField(field: string): boolean {
  return field === "source.ip" || field === "destination.ip";
}

function formatPacketFields(queryInput: PacketSet, ps: PacketSet): { shortPackets: string; fullPackets: string; expandable: boolean } {
  const fields = partFields(queryInput, ps);
  if (fields.length === 0) {
    return { shortPackets: "all packets", fullPackets: "all packets", expandable: false };
  }
  const shortParts: string[] = [];
  const fullParts: string[] = [];
  let expandable = false;
  for (const [field, value] of fields) {
    const items = value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    fullParts.push(`${field}=${items.join(", ")}`);
    if (items.length > COMPACT_VALUE_LIMIT) {
      expandable = true;
      const unit = isIpField(field) ? "prefixes" : "values";
      shortParts.push(`${field} (${items.length} ${unit})`);
    } else {
      shortParts.push(`${field}=${items.join(", ")}`);
    }
  }
  return {
    shortPackets: shortParts.join(", "),
    fullPackets: fullParts.join(", "),
    expandable,
  };
}

/** Summarizes removed and added summary parts with query-wide fields stripped. */
export function summarizeDiffParts(
  queryInput: PacketSet,
  removedParts: readonly SummaryPart[],
  addedParts: readonly SummaryPart[],
): DiffPartRow[] {
  const out: DiffPartRow[] = [];
  for (const pt of removedParts) {
    const pkt = formatPacketFields(queryInput, pt.packets);
    out.push({
      side: "before",
      verdictKind: summaryResultKind(pt.result),
      outcomeText: summaryResultText(pt.result),
      ...pkt,
    });
  }
  for (const pt of addedParts) {
    const pkt = formatPacketFields(queryInput, pt.packets);
    out.push({
      side: "after",
      verdictKind: summaryResultKind(pt.result),
      outcomeText: summaryResultText(pt.result),
      ...pkt,
    });
  }
  return out;
}

export function replyDiffSummary(reply: BranchChange["reply"], change?: BranchChange["change"]): string {
  if (change === "added" || change === "removed") return "unpaired";
  if (!reply) return "same";
  if (reply.before_not_run_reason || reply.not_run_reason) {
    const before = reply.before_ran ? "ran" : reply.before_not_run_reason ?? "not run";
    const after = reply.ran ? "ran" : reply.not_run_reason ?? "not run";
    return `before: ${before}, after: ${after}`;
  }
  if (reply.before_ran && !reply.ran) return "stopped running";
  if (!reply.before_ran && reply.ran) return "started running";
  if (reply.diff) {
    const c = reply.diff.counts;
    const total = c.changed + c.added + c.removed;
    const details: string[] = [];
    if (reply.diff.ingress_changed) details.push("ingress changed");
    if (total > 0) details.push(`${c.changed} changed, ${c.added} added, ${c.removed} removed`);
    else if (reply.diff.added_parts.length || reply.diff.removed_parts.length) details.push("result changed");
    if (reply.diff.incomplete?.length) details.push("incomplete");
    return details.join(", ") || "unchanged";
  }
  return "changed";
}

function branchPacketsLabel(queryInput: PacketSet, branch: Branch | undefined, setMode: boolean): string {
  if (!setMode || !branch) return "";
  return formatPacketFields(queryInput, branch.packets).shortPackets;
}

function branchDetail(b: BranchChange, repBranch: Branch | undefined): string {
  if (b.first_step !== null && b.first_step !== undefined) {
    const step = b.branch.step;
    if (step) {
      const where = step.device ? `${step.device} ${functionLabel(step)}` : step.function;
      return step.reason?.detail ? `step ${b.first_step}, ${where} (${step.reason.detail})` : `step ${b.first_step}, ${where}`;
    }
    return `step ${b.first_step}`;
  }
  if (repBranch) {
    const last = lastStep(repBranch);
    const where = last ? (last.device ? `${last.device} ${functionLabel(last)}` : last.function) : "";
    const detail = repBranch.verdict.reason?.detail ?? last?.reason.detail ?? "";
    if (where && detail) return `${where}, ${detail}`;
    return detail || where || "none";
  }
  return b.branch.verdict.reason?.detail ?? "none";
}

/**
 * Collapses raw branch diff rows using `collapsed` so each dead-end L2 flood
 * produces one concise diff row rather than one row per flooded switch port.
 */
export function collapseDiffBranches(
  diffBranches: readonly BranchChange[],
  answer: Answer,
  collapsed: CollapsedAnswer,
  setMode: boolean,
): CollapsedDiffBranches {
  const collapsedByIdx = new Map<number, Branch>();
  for (const b of collapsed.answer.branches) collapsedByIdx.set(b.index, b);

  const rawByIdx = new Map<number, Branch>();
  for (const b of answer.branches) rawByIdx.set(b.index, b);

  // Collect best change metadata for each collapsed representative branch.
  const groupBest = new Map<number, { change: string; beforeVerdict: string; replies: Set<string>; raw: BranchChange }>();
  for (const b of diffBranches) {
    if (b.change === "removed") continue;
    const candidate = collapsed.representativeOf.get(b.branch.index);
    const repIdx = candidate !== undefined && collapsed.floods.has(candidate) ? candidate : undefined;
    if (repIdx === undefined) continue;
    const cur = groupBest.get(repIdx);
    const beforeV = b.before ? b.before.verdict.kind : "none";
    const replies = cur?.replies ?? new Set<string>();
    if (b.change === "changed" && b.reply) replies.add(replyDiffSummary(b.reply, b.change));
    if (!cur || (cur.change !== "changed" && b.change === "changed") || (cur.beforeVerdict === "none" && beforeV !== "none")) {
      groupBest.set(repIdx, {
        change: cur?.change === "changed" || b.change === "changed" ? "changed" : b.change,
        beforeVerdict: cur && cur.beforeVerdict !== "none" ? cur.beforeVerdict : beforeV,
        replies,
        raw: cur?.change === "changed" ? cur.raw : b,
      });
    }
  }

  const seenRep = new Set<number>();
  const rows: CollapsedDiffRow[] = [];

  for (const b of diffBranches) {
    if (b.change === "removed") {
      rows.push({
        change: "removed",
        branchIndex: b.branch.index,
        beforeVerdict: b.branch.verdict.kind,
        afterVerdict: "none",
        packets: setMode ? formatPacketFields(answer.input, b.branch.packets).shortPackets : "",
        detail: b.branch.verdict.reason?.detail ?? "none",
        reply: replyDiffSummary(b.reply, b.change),
        floodCopies: 1,
        raw: b,
      });
      continue;
    }
    const candidate = collapsed.representativeOf.get(b.branch.index);
    const repIdx = candidate !== undefined && collapsed.floods.has(candidate) ? candidate : undefined;
    if (repIdx !== undefined) {
      if (seenRep.has(repIdx)) continue;
      seenRep.add(repIdx);
      const best = groupBest.get(repIdx)!;
      const repBranch = collapsedByIdx.get(repIdx);
      const flood = collapsed.floods.get(repIdx);
      const last = repBranch && lastStep(repBranch);
      const where = last ? (last.device ? `${last.device} ${functionLabel(last)}` : last.function) : "";
      const detail = flood
        ? where && repBranch?.verdict.reason?.detail
          ? `${where}, ${repBranch.verdict.reason.detail}`
          : (repBranch?.verdict.reason?.detail ?? where)
        : branchDetail(best.raw, repBranch);
      rows.push({
        change: best.change,
        branchIndex: repIdx,
        beforeVerdict: best.beforeVerdict,
        afterVerdict: repBranch?.verdict.kind ?? b.branch.verdict.kind,
        packets: branchPacketsLabel(answer.input, repBranch, setMode),
        detail,
        reply: best.replies.size ? [...best.replies].join(". ") : replyDiffSummary(null, best.raw.change),
        floodCopies: flood?.copies ?? 1,
        raw: best.raw,
      });
      continue;
    }
    const afterBranch = collapsedByIdx.get(b.branch.index) ?? rawByIdx.get(b.branch.index);
    rows.push({
      change: b.change,
      branchIndex: b.branch.index,
      beforeVerdict: b.before ? b.before.verdict.kind : "none",
      afterVerdict: b.branch.verdict.kind,
      packets: branchPacketsLabel(answer.input, afterBranch, setMode),
      detail: branchDetail(b, afterBranch),
      reply: replyDiffSummary(b.reply, b.change),
      floodCopies: 1,
      raw: b,
    });
  }

  return {
    rows,
    rawCount: diffBranches.length,
    hiddenCopies: Math.max(0, diffBranches.length - rows.length),
  };
}
