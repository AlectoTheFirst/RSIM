// Blast radius and N-1 link-failure sweep query form, summary banners, and result tables.
import { NO_FILL } from "../page/nofill";
import { Fragment } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import { Card, Empty } from "../page/Card";
import { HatchText } from "../page/Hatch";
import { Pill, type PillTone } from "../page/Pill";
import { Segmented } from "../page/Segmented";
import {
  type BlastCause,
  type BlastQueryDraft,
  type BlastRadiusOut,
  type ImpactKind,
  type PathChange,
  type PathChangeFilter,
  type ResultChange,
  type SweepMember,
  type SweepOut,
  causeCount,
  causeSummaryStats,
  filterByQuery,
  filterPathChanges,
  groupResultChanges,
  isSymmetryIrrelevant,
  packetSetDiffSummary,
  packetSetSummary,
  scenarioViewLabel,
  summaryResultKind,
  summaryResultText,
  sweepCounts,
} from "./model";

export type BlastSubTab = "summary" | "changed" | "paths" | "symmetry";
type SweepFilter = "all" | "changed" | "same" | "unknown" | "refused";

function breakableCommas(text: string) {
  const parts = text.split(",");
  if (parts.length === 1) return text;
  return parts.map((part, i) => (
    <Fragment key={i}>
      {part}
      {i < parts.length - 1 ? (
        <>
          ,<wbr />
        </>
      ) : null}
    </Fragment>
  ));
}

export function verdictTone(kind: string): PillTone {
  if (kind === "deliver") return "deliver";
  if (kind === "drop" || kind === "loop" || kind === "blackhole" || kind === "ttl_exceeded") return "drop";
  if (kind === "exit") return "exit";
  if (kind === "unknown") return "unknown";
  if (kind === "depends_on_path") return "parameter";
  return "muted";
}

export function impactTone(impact: ImpactKind): PillTone {
  if (impact === "broken") return "drop";
  if (impact === "unverified") return "unknown";
  if (impact === "rerouted") return "parameter";
  if (impact === "recovered") return "deliver";
  return "muted";
}

function changeTone(c: string): PillTone {
  if (c === "added") return "deliver";
  if (c === "removed") return "drop";
  return "parameter";
}

function sweepResultTone(result: string): PillTone {
  if (result === "unknown") return "unknown";
  if (result === "changed") return "parameter";
  if (result === "refused") return "drop";
  return "deliver";
}

function pathBeforeVerdict(p: PathChange): string {
  if (p.change === "removed") return p.path.verdict.kind;
  return p.before ? p.before.verdict.kind : "none";
}

function pathAfterVerdict(p: PathChange): string {
  if (p.change === "removed") return "none";
  return p.path.verdict.kind;
}

function causeReasonText(c: BlastCause): string {
  const before = c.before_step?.reason.detail || c.before_detail || "";
  const after = c.after_step?.reason.detail || c.after_detail || "";
  if (before && after && before !== after) return `${before} -> ${after}`;
  return after || before;
}

export function BlastQueryCard(props: {
  mode: "blast" | "sweep";
  draft: BlastQueryDraft;
  onDraft: (next: BlastQueryDraft) => void;
  busy: boolean;
  canRun: boolean;
  formErr: string | null;
  onRun: () => void;
  onExport?: () => void;
}) {
  const { draft, onDraft, mode } = props;
  const patch = (next: Partial<BlastQueryDraft>) => onDraft({ ...draft, ...next });

  const submit = (e: Event) => {
    e.preventDefault();
    props.onRun();
  };

  return (
    <Card label={mode === "blast" ? "Blast radius query" : "Failure sweep query"}>
      <form class="whatif-query-form" onSubmit={submit}>
        <div class="whatif-query-grid">
          <label class="whatif-field">
            <span class="t-label">Source IP or prefix</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.sourceIp}
              placeholder="10.0.0.0/24"
              onInput={(e) => patch({ sourceIp: e.currentTarget.value })}
            />
          </label>
          <label class="whatif-field">
            <span class="t-label">Destination IP or prefix</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.destinationIp}
              placeholder="10.20.0.0/24"
              onInput={(e) => patch({ destinationIp: e.currentTarget.value })}
            />
          </label>
          <label class="whatif-field">
            <span class="t-label">Transport</span>
            <select class="t-body" value={draft.transport} onChange={(e) => patch({ transport: e.currentTarget.value })}>
              <option value="">any</option>
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
              <option value="icmp">icmp</option>
            </select>
          </label>
          <label class="whatif-field">
            <span class="t-label">Packet assumptions</span>
            <select class="t-body" value={draft.unstated} onChange={(e) => patch({ unstated: e.currentTarget.value === "all" ? "all" : "defaults" })}>
              <option value="defaults">New connection</option>
              <option value="all">All packet combinations</option>
            </select>
          </label>
          {draft.transport === "tcp" ? (
            <label class="whatif-field">
              <span class="t-label">TCP flags</span>
              <input {...NO_FILL} type="text" class="t-value" value={draft.tcpFlags}
                placeholder={draft.unstated === "defaults" ? "syn" : "any"}
                onInput={(e) => patch({ tcpFlags: e.currentTarget.value })} />
            </label>
          ) : null}
          <label class="whatif-field">
            <span class="t-label">Destination port</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.destinationPort}
              placeholder="443 or 80-443"
              onInput={(e) => patch({ destinationPort: e.currentTarget.value })}
            />
          </label>
          <label class="whatif-field">
            <span class="t-label">Source port</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.sourcePort}
              placeholder={draft.unstated === "defaults" && ["tcp", "udp"].includes(draft.transport) ? "49152-65535" : "any"}
              onInput={(e) => patch({ sourcePort: e.currentTarget.value })}
            />
          </label>
          <label class="whatif-field">
            <span class="t-label">Ingress</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.ingress}
              placeholder="edge1/eth0"
              onInput={(e) => patch({ ingress: e.currentTarget.value })}
            />
          </label>
          <label class="whatif-field">
            <span class="t-label">Row limit</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.limit}
              placeholder="50"
              onInput={(e) => patch({ limit: e.currentTarget.value })}
            />
          </label>
          {mode === "sweep" ? (
            <>
              <label class="whatif-field">
                <span class="t-label">Devices</span>
                <input {...NO_FILL}
                  type="text"
                  class="t-value"
                  value={draft.devices}
                  placeholder="core1,core2"
                  onInput={(e) => patch({ devices: e.currentTarget.value })}
                />
              </label>
              <label class="whatif-field">
                <span class="t-label">Links</span>
                <input {...NO_FILL}
                  type="text"
                  class="t-value"
                  value={draft.links}
                  placeholder="core1:eth0,core2:eth1"
                  onInput={(e) => patch({ links: e.currentTarget.value })}
                />
              </label>
              <label class="whatif-field">
                <span class="t-label">Failure unit</span>
                <select class="t-value" value={draft.unit} onChange={(e) => patch({ unit: e.currentTarget.value as BlastQueryDraft["unit"] })}>
                  <option value="logical">Logical links</option>
                  <option value="physical">Physical ports and legs</option>
                  <option value="both">Both</option>
                </select>
              </label>
              <label class="whatif-field">
                <span class="t-label">Simultaneous failures</span>
                <input type="number" min="1" step="1" class="t-value" value={draft.depth} onInput={(e) => patch({ depth: e.currentTarget.value })} />
              </label>
              <label class="whatif-check-left">
                <input type="checkbox" checked={draft.preview} onChange={(e) => patch({ preview: e.currentTarget.checked })} />
                <span class="t-label">Count scenarios only</span>
              </label>
              <label class="whatif-field">
                <span class="t-label">Max scenarios</span>
                <input {...NO_FILL}
                  type="text"
                  class="t-value"
                  value={draft.members}
                  placeholder="16"
                  onInput={(e) => patch({ members: e.currentTarget.value })}
                />
              </label>
            </>
          ) : null}
        </div>
        <div class="whatif-query-actions">
          <label class="whatif-check-left">
            <input type="checkbox" checked={draft.reply} onChange={(e) => patch({ reply: e.currentTarget.checked })} />
            <span class="t-label">Trace reply</span>
          </label>
          {props.formErr ? <span class="c-drop t-body">{props.formErr}</span> : null}
          <span class="whatif-toolbar-end group">
            <button type="submit" class="primary" disabled={props.busy || !props.canRun}>
              {props.busy ? "Running" : mode === "blast" ? "Run blast radius" : draft.preview ? "Count scenarios" : "Run sweep"}
            </button>
            {props.onExport ? (
              <button type="button" onClick={props.onExport}>
                Export JSON
              </button>
            ) : null}
          </span>
        </div>
      </form>
    </Card>
  );
}

function emptyRows(total: number, listed: number, none: string, partial = false) {
  if (listed > 0) return <Empty>No matching rows</Empty>;
  if (total > 0) return <Empty>Row limit reached. The report lists 0 of {total} rows.</Empty>;
  return <Empty>{partial ? "Comparison incomplete" : none}</Empty>;
}

export function BlastReportView(props: {
  blast: BlastRadiusOut | null;
  busy: boolean;
  error: string | null;
  hasScenario: boolean;
  selectedCause: BlastCause | null;
  selectedResult: ResultChange | null;
  selectedPath: PathChange | null;
  onSelectCause: (item: BlastCause) => void;
  onSelectResult: (item: ResultChange) => void;
  onSelectPath: (item: PathChange) => void;
}) {
  const { blast } = props;
  const [subTab, setSubTab] = useState<BlastSubTab>("summary");
  const [pathFilter, setPathFilter] = useState<PathChangeFilter>("all");
  const [query, setQuery] = useState("");
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setExpandedGroups({});
    setPathFilter("all");
    setQuery("");
  }, [blast]);

  const pathTotal = blast ? blast.paths.counts.added + blast.paths.counts.removed + blast.paths.counts.changed : 0;
  const causes = blast ? causeCount(blast) : null;
  const pathsPartial = Boolean(blast?.paths.incomplete?.length);
  const symmetryPartial = Boolean(blast?.symmetry.incomplete?.length);
  const causeStats = useMemo(() => causeSummaryStats(blast?.causes ?? []), [blast]);
  const symIrrelevant = blast ? isSymmetryIrrelevant(blast.symmetry) : false;

  const causeRows = useMemo(
    () =>
      filterByQuery(blast?.causes ?? [], query, (c) => [
        c.impact,
        c.before,
        c.after,
        c.before_detail,
        c.after_detail,
        c.device,
        c.function,
        c.before_step?.reason.detail,
        c.after_step?.reason.detail,
        c.before_devices.join(" "),
        c.after_devices.join(" "),
        ...c.entry_points,
        blast ? packetSetDiffSummary(blast.compared, c.packets) : "",
        packetSetSummary(c.packets),
      ]),
    [blast, query],
  );

  const changedRows = useMemo(
    () =>
      filterByQuery(blast?.changed ?? [], query, (r) => [
        blast ? packetSetDiffSummary(blast.compared, r.packets) : "",
        packetSetSummary(r.packets),
        summaryResultText(r.before),
        summaryResultText(r.after),
      ]),
    [blast, query],
  );

  const groupedResults = useMemo(
    () => (blast ? groupResultChanges(blast.compared, changedRows) : []),
    [blast, changedRows],
  );

  const pathRows = useMemo(
    () => filterPathChanges(blast?.paths.paths ?? [], pathFilter, query),
    [blast, pathFilter, query],
  );

  const symRows = useMemo(
    () => filterByQuery(blast?.symmetry.regressions ?? [], query, (e) => [e.subject, e.detail, e.reason]),
    [blast, query],
  );

  const toggleGroup = (key: string) => {
    setExpandedGroups((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <>
      {blast ? (
        <Card label="Blast radius summary">
          <div class="whatif-summary">
            {blast.scenario_view ? <span class="t-label">{scenarioViewLabel(blast.scenario_view)}</span> : null}
            {blast.against_view ? <span class="t-label">against {scenarioViewLabel(blast.against_view)}</span> : null}
            {blast.incomplete?.length ? <span class="t-label">Incomplete comparison of {blast.incomplete.join(", ")}</span> : null}
            <div class="whatif-counts">
              <button type="button" class="whatif-count-btn" aria-pressed={subTab === "summary"} onClick={() => setSubTab("summary")}>
                {causes === null ? (
                  <HatchText>Cause count unavailable</HatchText>
                ) : (
                  <>
                    <span class={`t-title${causeStats.broken > 0 ? " c-drop" : ""}`}>{causes}</span>
                    <span class="t-label">{causes === 1 ? "cause" : "causes"}</span>
                  </>
                )}
              </button>
              <button type="button" class="whatif-count-btn" aria-pressed={subTab === "changed"} onClick={() => setSubTab("changed")}>
                <span class="t-title">{blast.changed_total}</span>
                <span class="t-label">changed results</span>
              </button>
              <button type="button" class="whatif-count-btn" aria-pressed={subTab === "paths"} onClick={() => setSubTab("paths")}>
                <span class="t-title">{pathTotal}</span>
                <span class="t-label">{pathsPartial ? "raw paths (partial)" : "raw paths"}</span>
              </button>
              <button
                type="button"
                class={`whatif-count-btn${symIrrelevant ? " whatif-count-muted" : ""}`}
                aria-pressed={subTab === "symmetry"}
                onClick={() => setSubTab("symmetry")}
              >
                <span class={`t-title${blast.symmetry.regressions_total > 0 ? " c-drop" : ""}`}>{blast.symmetry.regressions_total}</span>
                <span class="t-label">
                  {symIrrelevant
                    ? "symmetry (not applicable)"
                    : `symmetry (${blast.symmetry.before} to ${blast.symmetry.after})${symmetryPartial ? " (partial)" : ""}`}
                </span>
              </button>
            </div>
            <div class="t-label whatif-packets">
              compared: <span class="t-value ink">{breakableCommas(packetSetSummary(blast.compared))}</span>
            </div>
          </div>
        </Card>
      ) : null}

      <Card
        flush
        fill
        label="Blast radius details"
        head={
          <div class="whatif-toolbar">
            <Segmented<BlastSubTab>
              label="Blast radius section"
              value={subTab}
              options={["summary", "changed", "paths", "symmetry"]}
              text={(t) =>
                t === "summary"
                  ? blast ? `summary (${causes ?? "unavailable"})` : "summary"
                  : t === "changed"
                    ? `results (${blast?.changed_total ?? 0})`
                    : t === "paths"
                      ? `raw paths (${pathTotal}${pathsPartial ? ", partial" : ""})`
                      : `symmetry (${blast?.symmetry.regressions_total ?? 0}${symmetryPartial ? ", partial" : ""})`
              }
              onChange={setSubTab}
            />
            {subTab === "paths" && blast ? (
              <Segmented<PathChangeFilter>
                label="Raw path filter"
                value={pathFilter}
                options={["all", "changed", "added", "removed"]}
                text={(f) =>
                  f === "all"
                    ? `all (${pathTotal})`
                    : f === "changed"
                      ? `changed (${blast.paths.counts.changed})`
                      : f === "added"
                        ? `added (${blast.paths.counts.added})`
                        : `removed (${blast.paths.counts.removed})`
                }
                onChange={setPathFilter}
              />
            ) : null}
            <input {...NO_FILL}
              type="search"
              class="t-value whatif-filter"
              value={query}
              placeholder="Filter results"
              aria-label="Filter blast radius results"
              onInput={(e) => setQuery(e.currentTarget.value)}
            />
            {query || (subTab === "paths" && pathFilter !== "all") ? (
              <button type="button" onClick={() => { setQuery(""); setPathFilter("all"); }}>Clear filter</button>
            ) : null}
          </div>
        }
      >
        {props.error ? (
          <Empty problem>{props.error}</Empty>
        ) : props.busy && !blast ? (
          <Empty>evaluating blast radius</Empty>
        ) : !blast ? (
          <Empty>{props.hasScenario ? "enter a set query and run blast radius" : "select a scenario to run blast radius"}</Empty>
        ) : subTab === "summary" ? (
          <div class="whatif-table-wrap">
            <div class="whatif-summary-sections">
              <div class="whatif-section">
                <div class="whatif-section-head">
                  <span class="t-section">Forwarding causes ({causes ?? "unavailable"})</span>
                  {pathTotal > 0 ? (
                    <button type="button" onClick={() => setSubTab("paths")}>
                      Show raw paths ({pathTotal})
                    </button>
                  ) : null}
                </div>
                {causes === null ? (
                  <Empty>Cause count unavailable</Empty>
                ) : causeRows.length === 0 ? (
                  emptyRows(causes, blast.causes.length, "no forwarding causes changed")
                ) : (
                  <div class="whatif-layers">
                    {causeRows.map((c, i) => {
                      const sel = props.selectedCause === c;
                      const reason = causeReasonText(c);
                      const beforeChain = c.before_devices.join(" -> ") || "none";
                      const afterChain = c.after_devices.join(" -> ") || "none";
                      return (
                        <button
                          key={i}
                          type="button"
                          class={`whatif-cause-card${sel ? " selected" : ""}`}
                          onClick={() => props.onSelectCause(c)}
                        >
                          <div class="whatif-cause-head">
                            <Pill tone={impactTone(c.impact)}>{c.impact}</Pill>
                            <Pill tone={verdictTone(c.before)}>{c.before}</Pill>
                            <span class="t-label muted">to</span>
                            <Pill tone={verdictTone(c.after)}>{c.after}</Pill>
                            {c.device ? <span class="t-value strong">{c.device}</span> : null}
                            {c.function ? <span class="t-value muted">{c.function}</span> : null}
                            {c.flood ? (
                              <Pill tone="unknown">
                                {c.flood.device && c.flood.device !== c.device
                                  ? `flooded on ${c.flood.device} across ${c.flood.ports} ${c.flood.ports === 1 ? "port" : "ports"}`
                                  : `flooded across ${c.flood.ports} ${c.flood.ports === 1 ? "port" : "ports"}`}
                              </Pill>
                            ) : null}
                            <span class="whatif-toolbar-end t-label muted">
                              {c.flow_count} {c.flow_count === 1 ? "flow" : "flows"}
                              {c.entry_points_total > 0
                                ? `, ${c.entry_points_total} ${c.entry_points_total === 1 ? "entry point" : "entry points"}`
                                : ""}
                            </span>
                          </div>
                          {reason ? <div class="t-body muted">{reason}</div> : null}
                          <div class="whatif-cause-meta">
                            {c.before_devices.length > 0 || c.after_devices.length > 0 ? (
                              <div class="t-label whatif-path-chain">
                                path: <span class="t-value ink">{beforeChain}</span>
                                <span class="muted"> to </span>
                                <span class="t-value ink">{afterChain}</span>
                              </div>
                            ) : null}
                            <div class="t-label whatif-packets">
                              packets:{" "}
                              <span class="t-value ink">{breakableCommas(packetSetDiffSummary(blast.compared, c.packets))}</span>
                            </div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              <div class="whatif-section">
                <div class="whatif-section-head">
                  <span class="t-section">Traffic impact ({blast.changed_total})</span>
                  {blast.changed_total > 0 ? (
                    <button type="button" onClick={() => setSubTab("changed")}>
                      Show all results ({blast.changed_total})
                    </button>
                  ) : null}
                </div>
                {groupedResults.length === 0 ? (
                  emptyRows(blast.changed_total, blast.changed.length, "no changed results")
                ) : (
                  <table class="whatif-table">
                    <thead>
                      <tr>
                        <th>impact</th>
                        <th>before</th>
                        <th>after</th>
                        <th>packets</th>
                      </tr>
                    </thead>
                    <tbody>
                      {groupedResults.map((g) => {
                        const multi = g.items.length > 1;
                        const expanded = Boolean(expandedGroups[g.key]);
                        const singleItem = multi ? null : g.items[0]!;
                        const sel = singleItem !== null && props.selectedResult === singleItem;
                        return (
                          <Fragment key={g.key}>
                            <tr
                              tabIndex={0}
                              aria-selected={sel}
                              class={sel ? "selected" : undefined}
                              onClick={() => {
                                if (singleItem) props.onSelectResult(singleItem);
                                else toggleGroup(g.key);
                              }}
                              onKeyDown={(e) => {
                                if (e.target !== e.currentTarget) return;
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  if (singleItem) props.onSelectResult(singleItem);
                                  else toggleGroup(g.key);
                                }
                              }}
                            >
                              <td class="whatif-verdict">
                                <Pill tone={impactTone(g.impact)}>{g.impact}</Pill>
                              </td>
                              <td class="whatif-verdict">
                                <Pill tone={verdictTone(g.beforeKind)}>{g.beforeText}</Pill>
                              </td>
                              <td class="whatif-verdict">
                                <Pill tone={verdictTone(g.afterKind)}>{g.afterText}</Pill>
                              </td>
                              <td class="whatif-packets">
                                {multi ? (
                                  <span class="group">
                                    <span class="t-body">{g.packetsSummary}</span>
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        toggleGroup(g.key);
                                      }}
                                    >
                                      {expanded ? "Hide sub-groups" : `Show ${g.items.length} sub-groups`}
                                    </button>
                                  </span>
                                ) : (
                                  <span class="t-value">{breakableCommas(g.packetsSummary)}</span>
                                )}
                              </td>
                            </tr>
                            {multi && expanded
                              ? g.items.map((r, idx) => {
                                  const childSel = props.selectedResult === r;
                                  return (
                                    <tr
                                      key={`${g.key}:${idx}`}
                                      tabIndex={0}
                                      aria-selected={childSel}
                                      class={`whatif-group-child${childSel ? " selected" : ""}`}
                                      onClick={() => props.onSelectResult(r)}
                                      onKeyDown={(e) => {
                                        if (e.key === "Enter" || e.key === " ") {
                                          e.preventDefault();
                                          props.onSelectResult(r);
                                        }
                                      }}
                                    >
                                      <td class="t-index muted">{idx + 1}</td>
                                      <td class="whatif-verdict">
                                        <Pill tone={verdictTone(summaryResultKind(r.before))}>{summaryResultText(r.before)}</Pill>
                                      </td>
                                      <td class="whatif-verdict">
                                        <Pill tone={verdictTone(summaryResultKind(r.after))}>{summaryResultText(r.after)}</Pill>
                                      </td>
                                      <td class="t-value whatif-packets">
                                        {breakableCommas(packetSetDiffSummary(blast.compared, r.packets))}
                                      </td>
                                    </tr>
                                  );
                                })
                              : null}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </div>
        ) : subTab === "changed" ? (
          changedRows.length === 0 ? (
            emptyRows(blast.changed_total, blast.changed.length, "no changed results")
          ) : (
            <div class="whatif-table-wrap">
              <table class="whatif-table">
                <thead>
                  <tr>
                    <th>before</th>
                    <th>after</th>
                    <th>packets</th>
                  </tr>
                </thead>
                <tbody>
                  {changedRows.map((r, i) => {
                    const sel = props.selectedResult === r;
                    return (
                      <tr
                        key={i}
                        tabIndex={0}
                        aria-selected={sel}
                        class={sel ? "selected" : undefined}
                        onClick={() => props.onSelectResult(r)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            props.onSelectResult(r);
                          }
                        }}
                      >
                        <td class="whatif-verdict">
                          <Pill tone={verdictTone(summaryResultKind(r.before))}>{summaryResultText(r.before)}</Pill>
                        </td>
                        <td class="whatif-verdict">
                          <Pill tone={verdictTone(summaryResultKind(r.after))}>{summaryResultText(r.after)}</Pill>
                        </td>
                        <td class="t-value whatif-packets">{breakableCommas(packetSetDiffSummary(blast.compared, r.packets))}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        ) : subTab === "paths" ? (
          pathRows.length === 0 ? (
            emptyRows(pathTotal, blast.paths.paths.length, "no changed paths", pathsPartial)
          ) : (
            <div class="whatif-table-wrap">
              <table class="whatif-table">
                <thead>
                  <tr>
                    <th>change</th>
                    <th>branch</th>
                    <th>before</th>
                    <th>after</th>
                    <th>devices</th>
                    <th>first step</th>
                    <th>reason</th>
                    <th>reply</th>
                  </tr>
                </thead>
                <tbody>
                  {pathRows.map((p, i) => {
                    const sel = props.selectedPath === p;
                    const beforeV = pathBeforeVerdict(p);
                    const afterV = pathAfterVerdict(p);
                    const stepText =
                      p.first_step !== null && p.first_step !== undefined
                        ? p.path.step
                          ? `step ${p.first_step}: ${p.path.step.device ? `${p.path.step.device} ` : ""}${p.path.step.function}`
                          : `step ${p.first_step}`
                        : "";
                    const reasonText = p.path.verdict.reason?.detail || p.path.step?.reason.detail || "";
                    return (
                      <tr
                        key={i}
                        tabIndex={0}
                        aria-selected={sel}
                        class={sel ? "selected" : undefined}
                        onClick={() => props.onSelectPath(p)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            props.onSelectPath(p);
                          }
                        }}
                      >
                        <td>
                          <Pill tone={changeTone(p.change)}>{p.change}</Pill>
                        </td>
                        <td class="t-index">{p.path.index}</td>
                        <td>
                          <Pill tone={verdictTone(beforeV)}>{beforeV}</Pill>
                        </td>
                        <td>
                          <Pill tone={verdictTone(afterV)}>{afterV}</Pill>
                        </td>
                        <td class="t-value whatif-path-chain">{p.path.devices.join(" -> ")}</td>
                        <td class="t-value muted">{stepText || "none"}</td>
                        <td class="t-body muted">{reasonText || "none"}</td>
                        <td>{p.reply_changed ? <Pill tone="parameter">changed</Pill> : <span class="t-label muted">{blast?.paths.incomplete?.length ? "unknown" : "same"}</span>}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        ) : symRows.length === 0 ? (
          emptyRows(blast.symmetry.regressions_total, blast.symmetry.regressions.length,
            `symmetry ${blast.symmetry.before} to ${blast.symmetry.after}, no regressions`, symmetryPartial)
        ) : (
          <div class="whatif-table-wrap">
            <table class="whatif-table">
              <thead>
                <tr>
                  <th>subject</th>
                  <th>detail</th>
                  <th>reason</th>
                </tr>
              </thead>
              <tbody>
                {symRows.map((e, i) => (
                  <tr key={i}>
                    <td class="t-value strong">{e.subject}</td>
                    <td class="t-body">{e.detail}</td>
                    <td class="t-value muted">{e.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}

export function SweepReportView(props: {
  sweep: SweepOut | null;
  busy: boolean;
  error: string | null;
  stageBusy: boolean;
  selectedMember: SweepMember | null;
  onSelectMember: (m: SweepMember) => void;
  onStageLinkDown: (device: string, iface: string) => void;
}) {
  const { sweep } = props;
  const [filter, setFilter] = useState<SweepFilter>("all");
  const [query, setQuery] = useState("");

  const counts = useMemo(() => sweepCounts(sweep), [sweep]);
  const unknown = sweep?.members.filter((m) => m.result === "unknown").length ?? 0;
  const rows = useMemo(() => {
    const base = sweep?.members ?? [];
    const byResult = filter === "all" ? base : base.filter((m) => m.result === filter);
    return filterByQuery(byResult, query, (m) => [m.device, m.interface, m.result, m.detail, ...m.far, ...(m.layers ?? []), ...(m.forwarding ?? []), m.symmetry?.after]);
  }, [sweep, filter, query]);

  return (
    <>
      {sweep && sweep.combinations == null ? (
        <Card label="Sweep summary">
          <div class="whatif-summary">
            {sweep.scenario_view ? <span class="t-label">{scenarioViewLabel(sweep.scenario_view)}</span> : null}
            {sweep.completion ? (
              <span class={sweep.completion.incomplete ? "t-label c-drop" : "t-label"}>
                {sweep.completion.completed} of {sweep.completion.requested} completed, {sweep.completion.incomplete} incomplete
              </span>
            ) : null}
            <div class="whatif-counts">
              <button type="button" class="whatif-count-btn" aria-pressed={filter === "all"} onClick={() => setFilter("all")}>
                <span class="t-title">{sweep.members.length}</span>
                <span class="t-label">scenarios from {sweep.links_total} targets</span>
              </button>
              <button type="button" class="whatif-count-btn" aria-pressed={filter === "changed"} onClick={() => setFilter("changed")}>
                <span class="t-title">{counts.changed}</span>
                <span class="t-label">changed</span>
              </button>
              <button type="button" class="whatif-count-btn" aria-pressed={filter === "same"} onClick={() => setFilter("same")}>
                <span class="t-title">{counts.same}</span>
                <span class="t-label">same</span>
              </button>
              {unknown > 0 ? (
                <button type="button" class="whatif-count-btn" aria-pressed={filter === "unknown"} onClick={() => setFilter("unknown")}>
                  <span class="t-title">{unknown}</span>
                  <span class="t-label">unknown</span>
                </button>
              ) : null}
              <button type="button" class="whatif-count-btn" aria-pressed={filter === "refused"} onClick={() => setFilter("refused")}>
                <span class={`t-title${counts.refused > 0 ? " c-drop" : ""}`}>{counts.refused}</span>
                <span class="t-label">refused</span>
              </button>
              {counts.regressions > 0 ? (
                <span class="group">
                  <span class="t-value strong c-drop">{counts.regressions}</span>
                  <span class="t-label">symmetry regressions</span>
                </span>
              ) : null}
            </div>
          </div>
        </Card>
      ) : null}

      <Card
        flush
        fill
        label="Failure sweep results"
        head={
          <div class="whatif-toolbar">
            <Segmented<SweepFilter>
              label="Sweep result filter"
              value={filter}
              options={["all", "changed", "same", "unknown", "refused"]}
              text={(f) =>
                f === "all"
                  ? `all (${sweep?.members.length ?? 0})`
                  : f === "changed"
                    ? `changed (${counts.changed})`
                    : f === "same"
                      ? `same (${counts.same})`
                      : f === "unknown"
                        ? `unknown (${unknown})`
                        : `refused (${counts.refused})`
              }
              onChange={setFilter}
            />
            <input {...NO_FILL}
              type="search"
              class="t-value whatif-filter"
              value={query}
              placeholder="Filter links"
              aria-label="Filter sweep links"
              onInput={(e) => setQuery(e.currentTarget.value)}
            />
          </div>
        }
      >
        {props.error ? (
          <Empty problem>{props.error}</Empty>
        ) : props.busy && !sweep ? (
          <Empty>running failure sweep</Empty>
        ) : !sweep ? (
          <Empty>enter a set query and run sweep</Empty>
        ) : sweep.combinations != null ? (
          <Empty>
            {sweep.combinations} scenarios selected for preview
            {sweep.scenario_view ? ` on ${scenarioViewLabel(sweep.scenario_view)}` : ""}
          </Empty>
        ) : rows.length === 0 ? (
          <Empty>no matching links</Empty>
        ) : (
          <div class="whatif-table-wrap">
            <table class="whatif-table">
              <thead>
                <tr>
                  <th>result</th>
                  <th>link</th>
                  <th>far</th>
                  <th>changed packets</th>
                  <th>paths</th>
                  <th>symmetry</th>
                  <th>action</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((m, i) => {
                  const sel = props.selectedMember === m;
                  const pathSummary =
                    m.paths.changed + m.paths.added + m.paths.removed === 0
                      ? "none"
                      : `${m.paths.changed} chg, ${m.paths.added} add, ${m.paths.removed} rem`;
                  return (
                    <tr
                      key={i}
                      tabIndex={0}
                      aria-selected={sel}
                      class={sel ? "selected" : undefined}
                      onClick={() => props.onSelectMember(m)}
                      onKeyDown={(e) => {
                        if (e.target !== e.currentTarget) return;
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          props.onSelectMember(m);
                        }
                      }}
                    >
                      <td>
                        <Pill tone={sweepResultTone(m.result)}>{m.result}</Pill>
                        {m.forwarding?.map((change) => <Pill key={change} tone={impactTone(change)}>{change.replaceAll("_", " ")}</Pill>)}
                        {m.incomplete?.length ? <span class="t-label">Incomplete comparison of {m.incomplete.join(", ")}</span> : null}
                      </td>
                      <td class="t-value strong">
                        {m.layers?.length ? m.layers.map((l) => l.replace(/^link-down /, "")).join(", ") : m.device + ":" + m.interface}
                      </td>
                      <td class="t-value muted">{m.far.join(", ") || "none"}</td>
                      <td class="t-index">{m.changed_total}</td>
                      <td class="t-value muted">{pathSummary}</td>
                      <td>
                        {m.detail ? (
                          <span class="t-body c-drop">{m.detail}</span>
                        ) : m.symmetry ? (
                          <span class="group">
                            <span class="t-value">{m.symmetry.after}</span>
                            {m.symmetry.regressions_total > 0 ? <Pill tone="drop">{m.symmetry.regressions_total} reg</Pill> : null}
                          </span>
                        ) : (
                          <span class="muted">none</span>
                        )}
                      </td>
                      <td>
                        <button
                          type="button"
                          disabled={props.stageBusy}
                          onClick={(e) => {
                            e.stopPropagation();
                            props.onStageLinkDown(m.device, m.interface);
                          }}
                        >
                          Stage link-down
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
