// The view Trace: the query card, the outcome card with the path strip,
// the list of the paths or of the parts, the ladder of the selected path
// and the step panel.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiProblem, traceComparison, stepUrl } from "../api/client";
import type { Answer, PathAnswer, SetAnswer, SourceText, Span } from "../api/types";
import { Card, PanelLayout } from "../page/Card";
import { Hatch, HatchMark } from "../page/Hatch";
import { Icon } from "../page/Icon";
import { Panel } from "../page/Panel";
import { traceSites } from "./sites";
import { LEVELS, QueryBar } from "../page/Parts";
import { Pill, type PillTone } from "../page/Pill";
import { type Fields, explainReplay, fieldsOf, queryMode, rsimCommand, traceFields } from "../page/query";
import { Segmented } from "../page/Segmented";
import { keyForElement, keyPlace } from "../tables/model";
import { SIZE } from "../theme";
import { verdictTone } from "../whatif/BlastPanels";
import { type BranchChange, type QueryDiffOut } from "../whatif/model";
import { OutcomeSymbol, OutcomeWord, PathLadder, VerdictText, rowId } from "./Ladder";
import {
  type DecidingStep,
  type Dir,
  type Level,
  type PathRef,
  type StepRow,
  answerNotes,
  autoStep,
  destinationOf,
  exitNotice,
  functionLabel,
  answerFunctionWidth,
  ingressHint,
  ladder,
  ladderOf,
  noIngress,
  noteLabel,
  rowKeyOfStep,
} from "./layout";
import {
  type PathItem,
  type Strip,
  aclChecks,
  collapseFloodAnswer,
  forwardPaths,
  pathIndex,
  replyPaths,
  replyState,
  selectedPath,
  sessionText,
  stripOf,
  tally,
} from "./paths";
import { PartList, PathList, PathPicker } from "./SetLadder";
import {
  commonPermits, decisionCoverage, decisionParts, forwardingGroups, headerValues, lastPolicy, listing, outcomeHeadline,
  packetScope, partAnswer, recentOutcome, resultRows, unknownLabel, unresolvedPaths,
} from "./setLayout";
import { StepPanel } from "./StepPanel";
import { collapseDiffBranches, replyDiffSummary, summarizeDiffParts } from "./traceDiff";

const RECENT_KEY = "rsim.recent.v1";
const RECENT_MAX = 8;
const DIFF_BRANCH_PREVIEW = 12;

interface RecentQuery {
  key: string;
  fields: Fields;
  outcome?: string;
}

function cleanFields(f: Fields): Fields {
  const out: Fields = {};
  for (const [k, v] of Object.entries(f)) {
    const trimmed = v?.trim();
    if (trimmed) out[k as keyof Fields] = trimmed;
  }
  return out;
}

function loadRecent(): RecentQuery[] {
  try {
    const raw = sessionStorage.getItem(RECENT_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as RecentQuery[];
    return Array.isArray(parsed) ? parsed.filter((x) => x && typeof x.key === "string" && x.fields && typeof x.fields === "object") : [];
  } catch {
    return [];
  }
}

function saveRecent(list: RecentQuery[]): void {
  try {
    sessionStorage.setItem(RECENT_KEY, JSON.stringify(list));
  } catch {
    // Session storage is unavailable.
  }
}

function recentOutcomeText(text: string): string {
  return text.replaceAll("_", " ");
}

function recentOutcomeTone(text: string): PillTone {
  const lower = text.toLowerCase();
  if (lower.includes("drop") || lower.includes("denied")) return "drop";
  if (lower.includes("unknown")) return "unknown";
  if (lower.includes("exit")) return "exit";
  if (lower.includes("deliver")) return "deliver";
  return "muted";
}

function formatRecent(f: Fields): { src: string; dst: string; proto: string } {
  const src = f["source.ip"] ? (f["source.port"] ? `${f["source.ip"]}:${f["source.port"]}` : f["source.ip"]) : "";
  const dst = f["destination.ip"] ? (f["destination.port"] ? `${f["destination.ip"]}:${f["destination.port"]}` : f["destination.ip"]) : "";
  const proto = f["network.transport"] ?? "";
  return { src, dst, proto };
}

function diffChangeTone(change: string): PillTone {
  if (change === "added") return "deliver";
  if (change === "removed") return "drop";
  return "parameter";
}



/** An answer of the view with its twin and its query id. */
export interface TraceResult {
  comparison?: QueryDiffOut;
  twin: string;
  qid: string;
  out: PathAnswer | SetAnswer;
  down?: readonly string[];
}

export function useTraceLadder(
  answer: Answer | null, shown: Answer | null, level: Level, path: PathRef | null, reply: PathRef | null,
  setMode: boolean, pixels: number = SIZE.valueChar,
) {
  const model = useMemo(
    () => shown && path ? (reply ? ladderOf(shown, level, [path, reply], setMode) : ladder(shown, level, path, setMode)) : null,
    [shown, level, path?.branch, path?.replyOf, reply?.branch, reply?.replyOf, setMode],
  );
  const fnWidth = useMemo(() => answer ? answerFunctionWidth(answer, pixels) : SIZE.colFunction, [answer, pixels]);
  return { model, fnWidth };
}

/** The rows of the ladder: the forward path, the reply, or both one after the other. */
type Shown = Dir | "both";
const SHOWN: readonly Shown[] = ["forward", "reply", "both"];

/** Whether the query of an answer asks for the reply. */
const asksReply = (out: PathAnswer | SetAnswer) => (out.query as { reply?: boolean | null }).reply !== false;

/** Each outcome filter applies to summary parts in one direction. */
function Tally(props: { kinds: readonly string[]; filter: string | null; label: string; onFilter: (k: string | null) => void }) {
  return (
    <span class="group" role="group" aria-label={props.label}>
      {tally(props.kinds).map(([k, n]) => (
        <button type="button" class="tally" aria-pressed={props.filter === k} onClick={() => props.onFilter(props.filter === k ? null : k)}>
          <OutcomeWord kind={k} /> <span class="t-value">{n}</span>
        </button>
      ))}
    </span>
  );
}

function OriginalPackets({ packets }: { packets: Answer["input"] }) {
  return (
    <>
      {packets.members.map((member, i) => (
        <div class="list-field t-value">
          Original {i + 1} {member.original.encap?.length || member.original.inner
            ? JSON.stringify(member.original)
            : Array.from(headerValues({ members: [member] }, true), ([k, v]) => `${k} ${v}`).join(", ")}
        </div>
      ))}
    </>
  );
}

function Results(props: {
  answer: Answer;
  dir: Dir;
  filter: string | null;
  onFilter: (k: string | null) => void;
  forwardNumber?: string;
}) {
  const { answer, dir, filter } = props;
  const rows = useMemo(() => {
    const permit = commonPermits(answer);
    return resultRows(answer).map((row) => ({
      ...row,
      scope: answer.mode === "set" ? packetScope(answer.input, row.packets) : null,
      policy: row.verdict ? permit(row.verdict) : null,
    }));
  }, [answer]);
  const unresolved = useMemo(() => unresolvedPaths(answer), [answer]);
  const count = listing(answer);
  return (
    <div class="trace-results">
      <div class="result-heading">
        {answer.mode === "set" ? <strong>{outcomeHeadline(answer)}</strong> : null}
        {rows.length > 1 ? (
          <span class="group">
            <span class="t-label muted">Packet sets</span>
            <Tally kinds={rows.map((r) => r.kind)} filter={filter} label={`${dir} outcomes`} onFilter={props.onFilter} />
          </span>
        ) : null}
        <span class="t-index muted">{count} {dir} {count === "1" ? "path" : "paths"}</span>
      </div>
      {rows.filter((row) => !filter || row.kind === filter).map(({ index, kind, outcomes, verdict, packets, scope, policy }) => (
        <details key={index}>
          <summary>
            <span class={scope ? "decision-row" : undefined}>
              <span>
                {kind === "unknown" ? (
                  <>
                    <OutcomeWord kind={kind} /> {verdict?.reason ? unknownLabel(verdict)
                      : unresolved.length ? "See reasons by path" : "No path reason available"}
                  </>
                ) : verdict ? <VerdictText v={verdict} /> : <OutcomeWord kind={kind} />}
                {outcomes ? <span class="t-value"> ({outcomes})</span> : null}
                {policy ? <span class="muted policy-evidence">{policy}</span> : null}
              </span>
              {scope ? <span class="t-value">{scope}</span> : null}
            </span>
          </summary>
          {kind === "unknown" && verdict?.reason ? <div>{verdict.reason.detail}</div> : null}
          {verdict?.reason?.code ? <span class="muted">Reason code {verdict.reason.code}</span> : null}
          <OriginalPackets packets={packets} />
        </details>
      ))}
      {unresolved.length && (!filter || filter === "unknown") ? (
        <details class="path-reasons">
          <summary>Reasons by path ({unresolved.length})</summary>
          {unresolved.map(({ detail, paths, policy }) => (
            <div class="reason-group">
              <span class="t-label muted">
                {paths.length === 1 ? "Path" : "Paths"} {paths.map((n) => props.forwardNumber ? props.forwardNumber + "." + n : n).join(", ")}
              </span>
              <div>{detail}</div>
              {policy ? <span class="muted">{policy}</span> : null}
            </div>
          ))}
        </details>
      ) : null}
    </div>
  );
}

/** The outcome word of one reply path, then its destination, or its deciding step and reason. */
function ReplyOutcome(props: { p: PathItem; onStep: (d: DecidingStep) => void }) {
  const { p } = props;
  const v = p.verdict;
  const dest = destinationOf(v);
  const session = sessionText(p);
  return (
    <span class="verdict">
      <OutcomeWord kind={v.kind} />
      {dest ? (
        <>
          {" to "}
          <span class="t-value">{dest}</span>
        </>
      ) : null}
      {v.kind === "exit" && v.reason ? <span class="t-value"> {v.reason.detail}</span> : null}
      {v.kind !== "exit" && p.at ? (
        <>
          {" at "}
          <button type="button" class="link t-value" onClick={() => props.onStep(p.at!)}>
            {p.at.step.device ? `${p.at.step.device} ${functionLabel(p.at.step)}` : p.at.step.function}
          </button>
          <span class="muted">, {p.at.reason}</span>
        </>
      ) : null}
      {p.tunnel ? <span class="t-value">, {p.tunnel}</span> : null}
      {session ? <span class="t-value">{session}</span> : null}
    </span>
  );
}

/** The path strip: the source endpoint, each device of the path and the destination endpoint, joined by a line in the colour of the direction. */
function PathStrip(props: { strip: Strip; dir: Dir }) {
  const { strip, dir } = props;
  const items = strip.nodes.map((n) =>
    n.kind === "endpoint" ? (
      <span class="strip-node">
        <span class={`strip-dot ${n.end ? `dot-${strip.end}` : `dot-${dir}`}`} aria-hidden="true" />
        <span class="strip-name">
          <span class="t-value strong">{n.name}</span>
          {n.address ? <span class="t-index muted">{n.address}</span> : null}
        </span>
      </span>
    ) : (
      <span class="strip-node">
        <span class="strip-name">
          <span class="t-value strong">{n.name}</span>
          {n.site ? <span class="t-index muted">{n.site}</span> : null}
        </span>
      </span>
    ),
  );
  return (
    <div class="strip" role="group" aria-label="Path">
      {items.map((it, i) => (
        <>
          {i ? <span class={`strip-line line-${dir}`} aria-hidden="true" /> : null}
          {it}
        </>
      ))}
      {strip.atEndpoint ? null : (
        <>
          <span class={`strip-line line-${dir}`} aria-hidden="true" />
          <span class={`strip-end end-${strip.end}`} aria-hidden="true">
            {strip.end === "unknown" ? <Hatch w={SIZE.endSquare} h={SIZE.endSquare} /> : null}
          </span>
        </>
      )}
    </div>
  );
}

const NO_DEVICES: ReadonlyMap<string, string> = new Map();

/** A path change discards pending label reads and hides the previous path's labels. */
function useInventorySites(twin: string, devices: readonly string[], enabled: boolean): ReadonlyMap<string, string> {
  const [sites, setSites] = useState<{ twin: string; devices: readonly string[]; labels: ReadonlyMap<string, string> } | null>(null);
  useEffect(() => {
    setSites(null);
    if (!enabled || !twin || !devices.length) return;
    const controller = new AbortController();
    const { signal } = controller;
    traceSites(twin, devices, signal)
      .then((labels) => { if (!signal.aborted) setSites({ twin, devices, labels }); })
      .catch(() => undefined);
    return () => controller.abort();
  }, [enabled, twin, devices]);
  return enabled && sites?.twin === twin && sites.devices === devices ? sites.labels : NO_DEVICES;
}

/** The view Trace of a path query or a set query. */
export function TraceView(props: {
  twin: string;
  previousTime?: string | null;
  expiredTrace?: boolean;
  onLatest?: () => void;
  /** Base snapshot twin to diff against when a What-If scenario twin is evaluated. */
  baseTwin?: string | null;
  down?: readonly string[];
  fields: Fields;
  onFields: (f: Fields) => void;
  result: TraceResult | null;
  problem: string | null;
  busy: boolean;
  /** The text of the time of the query, or null. */
  timing: string | null;
  /** The row height of the preferences, in px. */
  row: number;
  onRun: (fields?: Fields) => void;
  /** Opens the Topology view with the paths of the answer. */
  onTopology?: (qid: string, branch: number) => void;
  copy: (text: string, what: string) => void;
  sourceLines?: (span: Span, signal?: AbortSignal) => Promise<SourceText>;
  canReadInventory?: boolean;
  canReadDevices?: boolean;
}) {
  const { result, fields, twin, copy } = props;
  const canReadInventory = props.canReadInventory ?? true;
  const canReadDevices = props.canReadDevices ?? true;
  const [level, setLevel] = useState<Level>("function");
  const [dir, setDir] = useState<Shown>("forward");
  const [fwdSel, setFwdSel] = useState<PathRef | null>(null);
  const [repSel, setRepSel] = useState<PathRef | null>(null);
  const [filter, setFilter] = useState<{ forward: string | null; reply: string | null }>({ forward: null, reply: null });
  const [detail, setDetail] = useState<"coverage" | "path" | "summary" | "reply" | null>(null);
  const [part, setPart] = useState<number | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const [showFloodCopies, setShowFloodCopies] = useState(false);
  const [showDiffBranches, setShowDiffBranches] = useState(false);
  const [showRawDiffBranches, setShowRawDiffBranches] = useState(false);
  const [showAllDiff, setShowAllDiff] = useState(false);
  const [expandedDiffParts, setExpandedDiffParts] = useState<Record<number, boolean>>({});
  const [askIngress, setAskIngress] = useState(0);
  const [recent, setRecent] = useState<RecentQuery[]>(loadRecent);
  const [pendingRun, setPendingRun] = useState(false);
  const [diffState, setDiffState] = useState<{
    key: string;
    out: QueryDiffOut | null;
    err: string | null;
    busy: boolean;
  }>({ key: "", out: null, err: null, busy: false });
  const firstInput = useRef<HTMLInputElement | null>(null);
  const autoOpen = useRef(false);
  const scrollSelected = useRef(false);
  const returnFocus = useRef<HTMLElement | null>(null);

  const out = result?.out ?? null;
  const answer: Answer | null = out?.answer ?? null;
  const setMode = out?.kind === "set_answer";
  const reply = out ? asksReply(out) : true;

  const resultDown = result?.down ?? [];
  const diffBase =
    result && resultDown.length > 0
      ? result.out.twin.base || props.baseTwin || null
      : result && props.baseTwin && result.twin !== props.baseTwin
        ? props.baseTwin
        : result && result.out.twin.base && result.out.twin.base !== result.out.twin.id
          ? result.out.twin.base
          : null;
  const diffKey = result && diffBase ? `${result.twin}\u0000${result.qid}\u0000${diffBase}\u0000${resultDown.join(",")}` : "";

  useEffect(() => {
    setShowDiffBranches(false);
    setShowRawDiffBranches(false);
    setShowAllDiff(false);
    setExpandedDiffParts({});
    if (!result || !diffBase) {
      setDiffState({ key: "", out: null, err: null, busy: false });
      return;
    }
    let live = true;
    setDiffState({ key: diffKey, out: null, err: null, busy: true });
    const controller = new AbortController();
    traceComparison(result, diffBase, controller.signal)
      .then((d) => {
        if (live) setDiffState({ key: diffKey, out: d, err: null, busy: false });
      })
      .catch((e: unknown) => {
        if (live) {
          setDiffState({
            key: diffKey,
            out: null,
            err: e instanceof ApiProblem ? e.detail : e instanceof Error ? e.message : String(e),
            busy: false,
          });
        }
      });
    return () => {
      live = false;
      controller.abort();
    };
  }, [diffKey, result]);

  useEffect(() => {
    if (!pendingRun) return;
    setPendingRun(false);
    props.onRun();
  }, [pendingRun, fields]);

  useEffect(() => {
    if (!answer) return;
    const cleaned = cleanFields(fields);
    if (!cleaned["source.ip"] || !cleaned["destination.ip"]) return;
    const key = JSON.stringify(Object.entries(cleaned).sort(([a], [b]) => (a < b ? -1 : 1)));
    setRecent((prev) => {
      const next = [{ key, fields: cleaned, outcome: recentOutcome(answer) }, ...prev.filter((r) => r.key !== key)].slice(0, RECENT_MAX);
      saveRecent(next);
      return next;
    });
  }, [result]);

  useEffect(() => {
    setDir("forward");
    setFwdSel(null);
    setRepSel(null);
    setFilter({ forward: null, reply: null });
    setDetail(null);
    setPart(answer && setMode ? (answer.branches[0]?.index ?? null) : null);
    setSelected(null);
    setOpen(false);
    setShowFloodCopies(false);
    autoOpen.current = !setMode;
  }, [result]);

  const grouped = useMemo(() => !!answer && forwardingGroups(answer).length > 0, [answer]);
  const collapsed = useMemo(() => (answer && !grouped ? collapseFloodAnswer(answer) : null), [answer, grouped]);
  const hiddenFloodCopies = collapsed?.hiddenCopies ?? 0;
  const floodBranchCount = collapsed?.floodBranchCount ?? 0;
  const activeAnswer = answer && collapsed && !showFloodCopies ? collapsed.answer : answer;

  const partsShown = useMemo(() => (activeAnswer && setMode ? decisionParts(activeAnswer) : []), [activeAnswer, setMode]);
  const selectedGroup = partsShown.find((p) => p.branch === part || (part !== null && p.branches?.includes(part))) ?? partsShown[0];
  const partSel = part !== null && selectedGroup?.branches?.includes(part) ? part : (selectedGroup?.branch ?? null);
  // The answer of the ladder: the path answer, or the selected part of a set answer.
  const shown = useMemo(() => (activeAnswer && setMode ? (partSel === null ? null : partAnswer(activeAnswer, partSel)) : activeAnswer), [activeAnswer, setMode, partSel]);

  const fwdAll = useMemo(() => (shown ? forwardPaths(shown) : []), [shown]);
  const fwd = selectedPath(fwdAll, fwdSel);
  const repAll = useMemo(() => (shown && fwd ? replyPaths(shown, fwd.branch) : []), [shown, fwd?.branch]);
  const rep = selectedPath(repAll, repSel);
  const hasReply = repAll.length > 0;
  const view: Shown = dir !== "forward" && hasReply ? dir : "forward";
  const d: Dir = view === "reply" ? "reply" : "forward";
  const path = d === "forward" ? fwd : rep;
  const list = d === "forward" ? fwdAll : repAll;
  const both = view === "both" && rep !== null;

  const { model, fnWidth } = useTraceLadder(answer, shown, level, path, both ? rep : null, setMode);
  const pathDevices = useMemo(() => (path ? (list.find((p) => p.ref.branch === path.branch && p.ref.replyOf === path.replyOf)?.devices ?? []) : []), [list, path?.branch, path?.replyOf]);
  const sites = useInventorySites(result?.twin ?? twin, pathDevices, canReadInventory && canReadDevices);
  const strip = useMemo(
    () => (shown && path ? stripOf(shown, path, (dev) => sites.get(dev) ?? null) : null),
    [shown, path?.branch, path?.replyOf, sites],
  );
  const rows = model?.rows ?? [];
  const at = rows.findIndex((r) => r.key === selected);
  const current: StepRow | null = at >= 0 ? rows[at]! : null;

  /** Selects the deciding step of a path and opens its panel. */
  function openStep(s: DecidingStep, scroll = true) {
    if (!shown) return;
    setDetail(null);

    const keep = dir === "both";
    if (s.path.replyOf === null) {
      if (!keep) setDir("forward");
      setFwdSel(s.path);
    } else {
      if (!keep) setDir("reply");
      setRepSel(s.path);
    }
    const key = rowKeyOfStep(ladder(shown, level, s.path, setMode).rows, s.path, s.step.index);
    if (!key) return;
    scrollSelected.current = scroll;
    setSelected(key);
    setOpen(true);
  }

  /** Selects a changed branch from the base diff table and opens its diverging step if present. */
  function selectDiffBranch(b: BranchChange, targetIdx?: number) {
    if (!answer || b.change === "removed") return;
    const idx = targetIdx ?? b.branch.index;
    const ref: PathRef = { branch: idx, replyOf: null };
    const inActive = activeAnswer?.branches.some((x) => x.index === idx) ?? false;
    if (!inActive && !showFloodCopies && hiddenFloodCopies > 0) {
      setShowFloodCopies(true);
    }
    if (setMode) {
      selectPart(idx);
      return;
    }
    const targetAnswer = inActive && activeAnswer ? activeAnswer : answer;
    setDir("forward");
    setFwdSel(ref);
    if (b.first_step !== null && b.first_step !== undefined) {
      const key = rowKeyOfStep(ladder(targetAnswer, level, ref, false).rows, ref, b.first_step);
      if (key) {
        scrollSelected.current = true;
        setSelected(key);
        setOpen(true);
        return;
      }
    }
    resetRow();
  }

  // A path query opens its deciding step without scrolling the outcome card off screen.
  // A set query starts at the top of the selected path.
  useEffect(() => {
    if (!autoOpen.current || !shown) return;
    autoOpen.current = false;
    const s = autoStep(shown);
    if (s) openStep(s, false);
  }, [shown]);

  useEffect(() => {
    if (selected && scrollSelected.current) {
      scrollSelected.current = false;
      document.getElementById(rowId(selected))?.scrollIntoView({ block: "nearest" });
    }
  }, [selected]);

  function resetRow() {
    setDetail(null);
    setSelected(null);
    setOpen(false);
  }

  function selectPart(branch: number) {
    if (branch === partSel) return;
    setDir("forward");
    setPart(branch);
    setFwdSel(null);
    setRepSel(null);
    setFilter((f) => ({ ...f, reply: null }));
    resetRow();
    autoOpen.current = false;
  }

  function selectPath(p: PathRef) {
    if (p.replyOf === null) {
      setFwdSel(p);
      setRepSel(null);
      setFilter((f) => ({ ...f, reply: null }));
    } else setRepSel(p);
    resetRow();
  }

  function setDirection(x: Shown) {
    if (x === view) return;
    setDir(x);
    resetRow();
  }

  function setKind(which: Dir, k: string | null) {
    setFilter((f) => ({ ...f, [which]: k }));
  }

  function selectRow(key: string, openIt: boolean) {
    setDetail(null);
    if (openIt && key === selected && open) setOpen(false);
    else {
      setSelected(key);
      if (openIt) setOpen(true);
    }
  }

  const copyExplain = (row: StepRow) => {
    const st = row.steps[row.steps.length - 1]!;
    if (!result) return;
    // The step of an answer opens through the query type of its query.
    const sent = fieldsOf(result.out.query as unknown as Record<string, unknown>);
    copy(explainReplay(setMode ? "set" : "path", result.twin, sent, row.path.branch, st.index, row.path.replyOf, resultDown), "rsim explain command");
  };
  const copyUrl = (row: StepRow) => {
    if (!result) return;
    const st = row.steps[row.steps.length - 1]!;
    copy(new URL(stepUrl(result.twin, result.qid, row.path.branch, st.index, row.path.replyOf, resultDown), window.location.href).href, "step URL");
  };
  const copyCommand = () => copy(rsimCommand(queryMode(fields), twin, traceFields(fields), props.down ?? []), "rsim command");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
      const place = keyPlace(t);
      if (keyForElement(place, e.key)) {
        if (place === "text" && e.key === "Escape") t?.blur();
        return;
      }
      switch (e.key) {
        case "j":
        case "k":
          if (rows.length) {
            const next = e.key === "j" ? Math.min(rows.length - 1, at + 1) : Math.max(0, at - 1);
            scrollSelected.current = true;
            setSelected(rows[next]!.key);
          }
          break;
        case "Enter":
          if (selected) selectRow(selected, true);
          else return;
          break;
        case "Escape":
          setOpen(false);
          setDetail(null);
          break;
        case "[":
        case "]": {
          const i = LEVELS.indexOf(level) + (e.key === "]" ? 1 : -1);
          if (i >= 0 && i < LEVELS.length) {
            setLevel(LEVELS[i]!);
          }
          break;
        }
        case "/":
          firstInput.current?.focus();
          break;
        case "r":
          if (hasReply) setDirection("reply");
          break;
        case "y":
          if (current) copyExplain(current);
          else copyCommand();
          break;
        default:
          return;
      }
      e.preventDefault();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  });

  returnFocus.current = selected ? document.getElementById(rowId(selected)) : null;
  const panel =
    open && current ? (
      <StepPanel
        key={JSON.stringify([result?.twin, result?.qid, result?.down])}
        row={current}
        actions={{ copyExplain, copyUrl, sourceLines: props.sourceLines }}
        onPrevious={at > 0 ? () => { scrollSelected.current = true; setSelected(rows[at - 1]!.key); } : null}
        onNext={at < rows.length - 1 ? () => { scrollSelected.current = true; setSelected(rows[at + 1]!.key); } : null}
        onClose={() => setOpen(false)}
        returnFocus={returnFocus}
      />
    ) : null;

  const boundary = answer && exitNotice(answer);
  const messages = out ? answerNotes(out) : [];
  const checks = answer ? aclChecks(answer) : [];
  const notes = messages.filter((n) => noteLabel(n) !== "defaults"
    && !(checks.length && n.startsWith("IPv4 ACL ")));
  const applied = messages.find((n) => noteLabel(n) === "defaults");
  const fwdItem = fwd ? fwdAll[pathIndex(fwdAll, fwd)] : undefined;

  const singlePath = !setMode && fwdAll.length === 1 && answer?.summary.length === 1
    && answer.summary[0]?.result.verdict?.kind === fwdItem?.verdict.kind && !answer.branches_cut && !answer.branches_overflow;
  const headline = singlePath && fwdItem ? (
    <VerdictText v={fwdItem.verdict} at={fwdItem.at} onStep={openStep} tunnel={fwdItem.tunnel} />
  ) : answer ? (
    <Results key={result?.qid} answer={answer} dir="forward" filter={filter.forward} onFilter={(k) => setKind("forward", k)} />
  ) : null;
  const replyAnswer = answer?.replies.find((r) => r.forward_branch === fwd?.branch)?.answer;
  const rs = shown && fwdItem ? replyState(shown, fwdItem.ref.branch, reply, repAll) : { kind: "none" as const };
  let replyLine = null;
  const singleReply = !setMode && rs.kind === "paths" && rs.paths.length === 1 && replyAnswer?.summary.length === 1
    && replyAnswer.summary[0]?.result.verdict?.kind === rs.paths[0]?.verdict.kind && !replyAnswer.branches_cut && !replyAnswer.branches_overflow;
  if (singleReply && rs.kind === "paths") {
    replyLine = <ReplyOutcome p={rs.paths[0]!} onStep={openStep} />;
  } else if (replyAnswer) {
    replyLine = <Results key={fwd?.branch} answer={replyAnswer} dir="reply" forwardNumber={fwdItem?.number}
      filter={filter.reply} onFilter={(k) => setKind("reply", k)} />;
  } else if (rs.kind === "not_run") replyLine = <span class="muted">{rs.reason}</span>;
  else if (rs.kind === "no_reply") replyLine = <span class="muted">No reply generated</span>;

  const warnings = answer ? (
    <>
      {answer.replies.some((r) => r.answer?.branches_cut || r.answer?.branches_overflow) ? (
        <div class="outcome-line"><Pill tone="unknown">Partial reply paths</Pill></div>
      ) : null}
      {boundary ? <div class="outcome-line muted">{boundary}</div> : null}
      {checks.map((check) => <AclWarning {...check} />)}
      {notes.length || noIngress(answer) ? (
        <div class="outcome-line">
          {notes.map((n) => (
            <HatchMark title={n}>{noteLabel(n)}</HatchMark>
          ))}
          {noIngress(answer) ? (
            <button type="button" onClick={() => setAskIngress((n) => n + 1)}>
              Select entry point
            </button>
          ) : null}
        </div>
      ) : null}
    </>
  ) : null;
  const setView = setMode && !!answer && !!activeAnswer && !props.busy && !props.problem;
  const forwardChoices = useMemo(() => {
    if (!activeAnswer || !selectedGroup) return [];
    const branches = new Set(selectedGroup.branches ?? [selectedGroup.branch]);
    return forwardPaths(activeAnswer).filter((p) => branches.has(p.ref.branch));
  }, [activeAnswer, selectedGroup]);
  const replyItem = rep ? repAll[pathIndex(repAll, rep)] : null;
  const selectedBranch = shown?.branches[0];
  const selectedPackets = selectedBranch?.packets;
  const policy = selectedBranch && lastPolicy(selectedBranch);
  const coverage = useMemo(() => answer && selectedGroup ? decisionCoverage(answer, selectedGroup) : null, [answer, selectedGroup]);
  const detailsTitle = detail === "summary" ? "Forward packet sets" : detail === "reply" ? "Replies for forward path " + fwdItem?.number
    : detail === "path" ? "Forward path " + fwdItem?.number : "Packet coverage";
  function inspect(next: typeof detail) {
    setOpen(false);
    setDetail(detail === next ? null : next);
  }
  const detailsPanel = detail && setView ? (
    <Panel key={detail} title={detailsTitle} label={detailsTitle} onClose={() => setDetail(null)} class="trace-evidence">
      {detail === "summary" ? headline : detail === "reply" ? replyLine :
        detail === "coverage" && coverage && selectedGroup ? (
          <>
            <span><OutcomeWord kind={selectedGroup.kind} /> {selectedGroup.place}</span>
            <span class="t-value">{packetScope(answer.input, coverage)}</span>
            {selectedGroup.policy ? <span>{selectedGroup.policy}</span> : null}
            {selectedGroup.reason ? <span>{selectedGroup.reason}</span> : null}
            {selectedGroup.sourceCount !== undefined ? <span>{selectedGroup.sourceCount} source addresses</span> : null}
            <details>
              <summary>Original packets for this decision</summary>
              <OriginalPackets packets={coverage} />
            </details>
          </>
        ) : selectedPackets && fwdItem ? (
          <>
            <VerdictText v={fwdItem.verdict} at={fwdItem.at} onStep={openStep} tunnel={fwdItem.tunnel} />
            <span class="t-value">{packetScope(answer.input, selectedPackets)}</span>
            <details>
              <summary>Original packets for this path</summary>
              <OriginalPackets packets={selectedPackets} />
            </details>
          </>
        ) : null}
    </Panel>
  ) : null;
  const controls = (
    <span class="group outcome-controls">
      {!setMode && props.timing ? <span class="t-index muted">{props.timing}</span> : null}
      {hiddenFloodCopies > 0 ? (
        <button type="button" onClick={() => {
          setShowFloodCopies((v) => !v);
          setFilter((f) => ({ ...f, forward: null }));
          resetRow();
        }}>
          {showFloodCopies ? "Collapse flood copies" : `Show flood copies (${floodBranchCount})`}
        </button>
      ) : null}
      {hasReply ? <Segmented<Shown> label="Direction" value={view} options={SHOWN} onChange={setDirection} /> : null}
      <Segmented<Level> label="Level" value={level} options={LEVELS} onChange={setLevel} />
      {result ? (
        <button type="button" onClick={copyCommand}>
          <span class="with-icon">
            <Icon name="copy" size={SIZE.iconSmall} />
            Copy command
          </span>
        </button>
      ) : null}
      {result && props.onTopology && fwd ? (
        <button type="button" onClick={() => props.onTopology!(result.qid, fwd.branch)}>
          {setMode ? `Show path ${fwd.branch + 1} in topology` : "Show in topology"}
        </button>
      ) : null}
    </span>
  );
  const freshness = props.previousTime && !props.busy ? (
    <div class="group" role="status">
      <span class="muted">Trace from {props.previousTime}. {props.expiredTrace ? "This snapshot has expired. Run on latest to inspect sources and topology." : "A newer snapshot is available."}</span>
      <button type="button" onClick={props.onLatest}>Run on latest</button>
    </div>
  ) : null;

  const activeDiff = diffState.key === diffKey ? diffState : null;
  const diffOut = activeDiff?.out ?? null;
  const diffTotals = diffOut
    ? diffOut.diff.counts.changed +
      diffOut.diff.counts.added +
      diffOut.diff.counts.removed +
      diffOut.diff.added_parts.length +
      diffOut.diff.removed_parts.length +
      Number(!!diffOut.diff.ingress_changed)
    : 0;
  const diffPartRows = useMemo(
    () => (diffOut && answer ? summarizeDiffParts(answer.input, diffOut.diff.removed_parts, diffOut.diff.added_parts) : []),
    [diffOut, answer],
  );
  const diffBranches = diffOut?.diff.branches ?? [];
  const collapsedDiff = useMemo(
    () => (diffOut && answer && collapsed ? collapseDiffBranches(diffOut.diff.branches, answer, collapsed, setMode) : null),
    [diffOut, answer, collapsed, setMode],
  );
  const collapsedRows = collapsedDiff?.rows ?? [];
  const collapsedHidden = collapsedDiff?.hiddenCopies ?? 0;
  const hasPartSummary = diffPartRows.length > 0;
  const branchesOpen = showDiffBranches || !setMode || !hasPartSummary;
  const visibleCollapsedDiff = showAllDiff ? collapsedRows : collapsedRows.slice(0, DIFF_BRANCH_PREVIEW);
  const visibleRawDiff = showAllDiff ? diffBranches : diffBranches.slice(0, DIFF_BRANCH_PREVIEW);

  return (
    <div class={setView ? (diffBase ? "page trace-set" : "page trace-set fill") : "page"}>
      <Card label="Query" class="query-card">
        <QueryBar
          twin={twin}
          fields={fields}
          found={answer && !props.busy ? ingressHint(answer, answer.branches.find((b) => b.index === fwd?.branch) ?? null) : null}
          askIngress={askIngress}
          row={props.row}
          busy={props.busy}
          onFields={props.onFields}
          onRun={props.onRun}
          firstInput={firstInput}
          applied={applied}
        />
      </Card>
      {!setView ? freshness : null}
      {setView ? (
        <Card label="Outcome" class="trace-overview" flush>
          <div class="result-heading" aria-live="polite">
            <span class="t-label muted">forward</span>
            <strong>{outcomeHeadline(answer)}</strong>
            <span class="t-index muted">{listing(activeAnswer)} forward {listing(activeAnswer) === "1" ? "path" : "paths"}</span>
            <button type="button" class="link" onClick={() => inspect("summary")}>Packet sets ({answer.summary.length})</button>
            {selectedGroup ? <button type="button" class="link" onClick={() => inspect("coverage")}>Selected coverage</button> : null}
            {freshness}
            {props.timing ? <span class="t-index muted trace-time">{props.timing}</span> : null}
          </div>
          {warnings}
          {partsShown.length ? (
            <PartList answer={activeAnswer} parts={partsShown} selected={partSel} onSelect={selectPart} row={props.row} expanded={!model?.rows.length} />
          ) : headline}
        </Card>
      ) : props.busy || props.problem || answer ? (
        <Card label="Outcome" class="outcome-card">
          <div class="outcome" aria-live="polite">
            <div class="outcome-main">
              {props.busy ? (
                <span class="muted">running</span>
              ) : props.problem ? (
                <span>{props.problem}</span>
              ) : answer ? (
                <>
                  <div class="outcome-line">
                    {replyLine ? <span class="t-label muted outcome-dir">forward</span> : null}
                    {headline}
                  </div>
                  {replyLine ? (
                    <div class="outcome-line">
                      <span class="t-label muted outcome-dir">reply</span>
                      {replyLine}
                    </div>
                  ) : null}
                  {fwdItem && !singlePath && !setMode && fwdAll.length === 1 ? (
                    <div class="outcome-line">
                      <span class="t-label muted">Path {fwdItem.number}</span>
                      <OutcomeSymbol kind={fwdItem.verdict.kind} />
                      <VerdictText v={fwdItem.verdict} at={fwdItem.at} onStep={openStep} tunnel={fwdItem.tunnel} />
                    </div>
                  ) : null}
                  {rs.kind === "paths" && rs.paths.length === 1 && !singleReply ? (
                    <div class="outcome-line">
                      <span class="t-label muted">Reply path {rs.paths[0]!.number}</span>
                      <ReplyOutcome p={rs.paths[0]!} onStep={openStep} />
                    </div>
                  ) : null}
                  {warnings}
                </>
              ) : null}
            </div>
            {answer && !props.busy && !props.problem ? controls : null}
          </div>
          {strip && pathDevices.length > 1 && !props.busy && !props.problem ? <PathStrip strip={strip} dir={d} /> : null}
        </Card>
      ) : recent.length > 0 ? (
        <Card
          title="Recent queries"
          head={
            <span class="page-actions">
              <button
                type="button"
                class="ghost"
                onClick={() => {
                  setRecent([]);
                  saveRecent([]);
                }}
              >
                Clear
              </button>
            </span>
          }
          flush
        >
          <div class="recent-list">
            {recent.map((r) => {
              const { src, dst, proto } = formatRecent(r.fields);
              return (
                <button
                  key={r.key}
                  type="button"
                  class="recent-row"
                  onClick={() => {
                    props.onFields(r.fields);
                    setPendingRun(true);
                  }}
                >
                  <span class="t-value">{src}</span>
                  <span class="t-label">to</span>
                  <span class="t-value">{dst}</span>
                  {proto ? <span class="t-label">{proto}</span> : null}
                  {r.outcome ? (
                    <span class="recent-outcome">
                      <Pill tone={recentOutcomeTone(r.outcome)}>{recentOutcomeText(r.outcome)}</Pill>
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>
        </Card>
      ) : null}
      {diffBase && answer && !props.busy && !props.problem ? (
        <Card label="Diff vs base" class="trace-diff-card">
          <div class="trace-diff-head">
            <span class="t-section">Diff vs base</span>
            <span class="t-value muted">{diffBase}</span>
            {activeDiff?.busy ? (
              <span class="muted">comparing</span>
            ) : activeDiff?.err ? (
              <span class="c-drop t-body">{activeDiff.err}</span>
            ) : diffOut ? (
              diffTotals === 0 ? (
                diffOut.diff.incomplete?.length ? null : <Pill tone="deliver">unchanged</Pill>
              ) : (
                <span class="group">
                  {hasPartSummary ? (
                    <Pill tone="parameter">
                      {diffOut.diff.removed_parts.length} before, {diffOut.diff.added_parts.length} after
                    </Pill>
                  ) : (
                    <>
                      {collapsedRows.length > 0 ? (
                        <Pill tone="parameter">
                          {collapsedRows.length} {collapsedRows.length === 1 ? "path changed" : "paths changed"}
                        </Pill>
                      ) : null}
                    </>
                  )}
                  {setMode && hasPartSummary && diffBranches.length > 0 ? (
                    <button
                      type="button"
                      onClick={() => {
                        setShowDiffBranches((v) => !v);
                        setShowRawDiffBranches(false);
                        setShowAllDiff(false);
                      }}
                    >
                      {showDiffBranches
                        ? "Hide branch diff"
                        : `Show branch diff (${collapsedRows.length}${collapsedHidden > 0 ? ` of ${diffBranches.length}` : ""})`}
                    </button>
                  ) : null}
                  {branchesOpen && collapsedHidden > 0 ? (
                    <button
                      type="button"
                      onClick={() => {
                        setShowRawDiffBranches((v) => !v);
                        setShowAllDiff(false);
                      }}
                    >
                      {showRawDiffBranches ? `Collapse flood copies (${collapsedRows.length})` : `Show raw branches (${diffBranches.length})`}
                    </button>
                  ) : null}
                  {branchesOpen && (showRawDiffBranches ? diffBranches.length : collapsedRows.length) > DIFF_BRANCH_PREVIEW ? (
                    <button type="button" onClick={() => setShowAllDiff((v) => !v)}>
                      {showAllDiff
                        ? `Show first ${DIFF_BRANCH_PREVIEW}`
                        : `Show all ${showRawDiffBranches ? diffBranches.length : collapsedRows.length}`}
                    </button>
                  ) : null}
                </span>
              )
            ) : null}
            {diffOut?.diff.ingress_changed ? <Pill tone="parameter">Ingress changed</Pill> : null}
            {diffOut?.diff.incomplete?.length ? (
              <Pill tone="unknown">Incomplete comparison of {diffOut.diff.incomplete.join(", ")}</Pill>
            ) : null}
          </div>
          {diffOut && diffPartRows.length > 0 ? (
            <div class="trace-diff-parts">
              {diffPartRows.map((pt, i) => {
                const expanded = Boolean(expandedDiffParts[i]);
                return (
                  <div key={i} class="trace-diff-part-row">
                    <Pill tone={pt.side === "before" ? "drop" : "deliver"}>{pt.side}</Pill>
                    <Pill tone={verdictTone(pt.verdictKind)}>{pt.outcomeText}</Pill>
                    <span class="t-value trace-diff-packets">{expanded ? pt.fullPackets : pt.shortPackets}</span>
                    {pt.expandable ? (
                      <button
                        type="button"
                        onClick={() => setExpandedDiffParts((prev) => ({ ...prev, [i]: !prev[i] }))}
                      >
                        {expanded ? "Hide prefixes" : "Show prefixes"}
                      </button>
                    ) : null}
                  </div>
                );
              })}
            </div>
          ) : null}
          {diffOut && branchesOpen && !showRawDiffBranches && visibleCollapsedDiff.length > 0 ? (
            <div class="whatif-table-wrap">
              <table class="whatif-table">
                <thead>
                  <tr>
                    <th>change</th>
                    {setMode ? <th>packets</th> : <th>branch</th>}
                    <th>before</th>
                    <th>after</th>
                    <th>detail</th>
                    <th>reply</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleCollapsedDiff.map((row, i) => (
                    <tr
                      key={i}
                      tabIndex={row.change === "removed" ? undefined : 0}
                      onClick={() => selectDiffBranch(row.raw, row.branchIndex)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          selectDiffBranch(row.raw, row.branchIndex);
                        }
                      }}
                    >
                      <td>
                        <Pill tone={diffChangeTone(row.change)}>{row.change}</Pill>
                      </td>
                      {setMode ? (
                        <td class="t-value">{row.packets || "all packets"}</td>
                      ) : (
                        <td class="t-index">{row.branchIndex + 1}</td>
                      )}
                      <td>
                        <Pill tone={verdictTone(row.beforeVerdict)}>{row.beforeVerdict}</Pill>
                      </td>
                      <td>
                        <Pill tone={verdictTone(row.afterVerdict)}>{row.afterVerdict}</Pill>
                      </td>
                      <td class="t-value muted">{row.detail}</td>
                      <td class="t-value muted">{row.reply}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
          {diffOut && branchesOpen && showRawDiffBranches && visibleRawDiff.length > 0 ? (
            <div class="whatif-table-wrap">
              <table class="whatif-table">
                <thead>
                  <tr>
                    <th>change</th>
                    <th>branch</th>
                    <th>before</th>
                    <th>after</th>
                    <th>first step</th>
                    <th>reply</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleRawDiff.map((b, i) => {
                    const beforeV = b.change === "removed" ? b.branch.verdict.kind : b.before ? b.before.verdict.kind : "none";
                    const afterV = b.change === "removed" ? "none" : b.branch.verdict.kind;
                    const step = b.branch.step;
                    const stepText =
                      b.first_step !== null && b.first_step !== undefined
                        ? step
                          ? `step ${b.first_step}, ${step.device ? `${step.device} ` : ""}${step.function}${step.reason?.detail ? ` (${step.reason.detail})` : ""}`
                          : `step ${b.first_step}`
                        : "none";
                    return (
                      <tr
                        key={i}
                        tabIndex={b.change === "removed" ? undefined : 0}
                        onClick={() => selectDiffBranch(b)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            selectDiffBranch(b);
                          }
                        }}
                      >
                        <td>
                          <Pill tone={diffChangeTone(b.change)}>{b.change}</Pill>
                        </td>
                        <td class="t-index">{b.branch.index + 1}</td>
                        <td>
                          <Pill tone={verdictTone(beforeV)}>{beforeV}</Pill>
                        </td>
                        <td>
                          <Pill tone={verdictTone(afterV)}>{afterV}</Pill>
                        </td>
                        <td class="t-value muted">{stepText}</td>
                        <td class="t-value muted">{replyDiffSummary(b.reply, b.change)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
        </Card>
      ) : null}
      {answer && !props.busy && !props.problem ? (
        <PanelLayout panel={detailsPanel ?? panel} fill={!!setView && !diffBase}>
          {!setMode && list.length > 1 ? (
            <Card title="Paths" flush>
              <PathList paths={list} selected={path ? pathIndex(list, path) : null} onSelect={(i) => selectPath(list[i]!.ref)} row={props.row} />
            </Card>
          ) : null}
          {setView && fwdItem ? (
            <Card label="Selected path" flush class="trace-selection">
              <div class="trace-tools">
                <PathPicker answer={activeAnswer} paths={forwardChoices} selected={fwdItem} onSelect={(p) => selectPart(p.ref.branch)} row={props.row} />
                <button type="button" class="link" onClick={() => inspect("path")}>Path details</button>
                {policy && fwd && view !== "reply" ? (
                  <button type="button" class="link" onClick={() => openStep({ path: fwd, step: policy, reason: policy.reason.detail })}>
                    Go to policy
                  </button>
                ) : null}
                {replyAnswer ? (
                  <button type="button" class="link" onClick={() => inspect("reply")}>
                    <span class="t-label">Reply</span> {outcomeHeadline(replyAnswer)}
                  </button>
                ) : replyLine}
                {view !== "forward" && replyAnswer && replyItem ? (
                  <PathPicker answer={replyAnswer} paths={repAll} selected={replyItem} onSelect={(p) => selectPath(p.ref)} row={props.row} />
                ) : null}
                {controls}
              </div>
              {strip && pathDevices.length > 0 ? <PathStrip strip={strip} dir={d} /> : null}
            </Card>
          ) : null}
          {model && model.rows.length ? (
            <Card key={setMode ? result?.qid + "/" + fwd?.branch + "/" + view + "/" + rep?.branch : "path"} label="Ladder" flush class={setMode ? "trace-ladder" : undefined}>
              <PathLadder model={model} fnWidth={fnWidth} h={props.row} selected={selected} onSelect={selectRow} />
            </Card>
          ) : null}
        </PanelLayout>
      ) : null}
    </div>
  );
}

export function AclWarning({ check: c, leg }: ReturnType<typeof aclChecks>[number]) {
  return (
    <div class="outcome-line">
      <Pill tone={c.unread ? "unknown" : "drop"}>IPv4 ACL {c.list}</Pill>
      {leg}. {c.device} {c.interface} {c.direction}. Configured {c.configured}. Observed {c.observed}. Check {c.fields.join(", ")}.
    </div>
  );
}
