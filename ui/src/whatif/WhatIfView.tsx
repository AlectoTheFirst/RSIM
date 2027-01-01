// The What-If view: the scenario list by origin with the actions of the
// active draft or named scenario, ordered layers with enable toggles,
// previews and edits, guardrail suite selection, epistemic impact report,
// blast radius, N-1 link-failure sweep, and the detail panel of the selected
// change or preview.
import { NO_FILL } from "../page/nofill";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  ApiProblem,
  cloneScenario,
  createDraft,
  createScenario,
  deleteScenario,
  getDraft,
  getImpact,
  getScenario,
  importScenario,
  listDrafts,
  listScenarios,
  runBlastRadius,
  runSweep,
} from "../api/client";
import { type SuiteSelection, useSuiteCatalog } from "./suites";
import { DeleteButton } from "../inventory/parts";
import { Card, Empty, PanelLayout } from "../page/Card";
import { Hatch } from "../page/Hatch";
import { Icon } from "../page/Icon";
import { Panel } from "../page/Panel";
import { Pill, type PillTone } from "../page/Pill";
import { Segmented } from "../page/Segmented";
import { toast, toastProblem } from "../page/notes";
import { isSnapshot } from "../page/url";
import { SIZE } from "../theme";
import { BlastQueryCard, BlastReportView, SweepReportView, impactTone, verdictTone } from "./BlastPanels";
import { LayerEditor } from "./LayerEditor";
import {
  type AssertionChange,
  type BlastCause,
  type BlastQueryDraft,
  type BlastRadiusOut,
  type ConvergenceChange,
  type EditIn,
  type ImpactBucket,
  type ImpactCategory,
  type ImpactOut,
  type LayerOut,
  type PathChange,
  type PreviewOut,
  type ResultChange,
  type RouteChange,
  type ScenarioBrief,
  type ScenarioOut,
  type SessionChange,
  type SweepMember,
  type SweepOut,
  type SymmetryChange,
  type WhatIfSession,
  type WhatIfTab,
  buildBlastQueryBody,
  defaultCategory,
  emptyBlastDraft,
  enabledLayerCount,
  filterByQuery,
  freshnessLabel,
  groupScenarios,
  impactCounts,
  impactKey,
  isGithub,
  layerKindLabel,
  matchesScenarioView,
  originLabel,
  packetSetFields,
  packetSetSummary,
  routeFields,
  routeSideText,
  routeTable,
  scenarioNameError,
  sessionEditable,
  sessionOf,
  shortSha,
  summaryResultKind,
  summaryResultText,
} from "./model";
import { addLayerNoted, downloadJson, exportSessionSpec, sessionOps } from "./ops";

export interface WhatIfProps {
  /** Base snapshot or twin selected in the top bar. */
  twin: string;
  /** The newest built snapshot of the store, the target of a rebase, or null. */
  held: string | null;
  /** Scenario name from the URL to open on initial load, or null. */
  initialScenario?: string | null;
  /** Current active what-if session held at the app level. */
  session: WhatIfSession | null;
  /** Updates the active session held at the app level. */
  onSession: (s: WhatIfSession | null, from?: WhatIfSession | null) => void;
  /** Selected suite names held at the app level (shared with CLI copy). */
  suites: SuiteSelection;
  onSuites: (names: SuiteSelection) => void;
  /** Opens Trace with a pre-filled destination prefix on the evaluated twin. */
  onTracePrefix?: (prefix: string) => void;
  /** Opens Topology focused on a device on the evaluated twin. */
  onTopologyDevice?: (device: string) => void;
  /** Opens Tables on a table with optional filters on the evaluated twin. */
  onTables?: (table: string, filters?: Record<string, string>) => void;
  /** Whether the user can create and edit named scenarios (`rsim.whatif.write`). */
  canWrite?: boolean;
  /** Whether the user can export JSON reports (`rsim.twin.export`). */
  canExport?: boolean;
}

type Detail =
  | { kind: "route"; item: RouteChange }
  | { kind: "session"; item: SessionChange }
  | { kind: "convergence"; item: ConvergenceChange }
  | { kind: "assertion"; item: AssertionChange }
  | { kind: "symmetry"; item: SymmetryChange }
  | { kind: "blast-cause"; item: BlastCause }
  | { kind: "blast-result"; item: ResultChange }
  | { kind: "blast-path"; item: PathChange }
  | { kind: "sweep"; item: SweepMember }
  | { kind: "layer"; layer: LayerOut; previews: PreviewOut[] };

/** The open form of the scenario card. */
type ScenarioForm = "new" | "import" | "clone" | "meta" | null;

function errText(e: unknown): string {
  return e instanceof ApiProblem ? e.detail : e instanceof Error ? e.message : String(e);
}

function changeTone(c: string): PillTone {
  if (c === "added") return "deliver";
  if (c === "removed") return "drop";
  return "parameter";
}

function suiteTone(r: string): PillTone {
  if (r === "pass" || r === "confirmed") return "deliver";
  if (r === "fail" || r === "refuted") return "drop";
  return "unknown";
}

function freshnessTone(state: ScenarioBrief["base_state"]): PillTone {
  return state === "stale" ? "drop" : "muted";
}

/** The body of `POST /v1/scenarios/import` for a JSON text: a portable scenario or a scenario file. */
function importBody(text: string, name: string, base: string | null): { body: Parameters<typeof importScenario>[0] } | { error: string } {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return { error: "not JSON" };
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) return { error: "not a JSON object" };
  const n = name.trim() || null;
  if ("rsim_scenario_spec" in data) {
    return { body: { spec: data as Parameters<typeof importScenario>[0]["spec"], name: n, base } };
  }
  if ("rsim_scenario" in data) return { body: { file: data, name: n } };
  return { error: "no rsim_scenario_spec or rsim_scenario" };
}

/** One row of the scenario list. */
function ScenarioRow(props: { item: ScenarioBrief; active: boolean; busy: boolean; onOpen: () => void }) {
  const s = props.item;
  const fresh = freshnessLabel(s.base_state);
  const sha = shortSha(s.source_sha);
  return (
    <button
      type="button"
      class="whatif-scenario-item"
      aria-current={props.active ? "true" : undefined}
      disabled={props.busy}
      onClick={props.onOpen}
    >
      <span class="whatif-scenario-item-head">
        <span class="t-value strong">{s.scenario}</span>
        {fresh ? <Pill tone={freshnessTone(s.base_state)}>{fresh}</Pill> : null}
      </span>
      <span class="whatif-scenario-item-meta t-label">
        <span>
          {s.layers} {s.layers === 1 ? "layer" : "layers"}
        </span>
        {s.author ? <span>{s.author}</span> : null}
        {s.updated_at ? <span>{s.updated_at}</span> : null}
        {s.origin === "github_pr" && s.pr_number != null ? <span>PR #{s.pr_number}</span> : sha ? <span class="t-index">{sha}</span> : null}
      </span>
    </button>
  );
}

export function WhatIfView(props: WhatIfProps) {
  const { twin, session, onSession } = props;
  const canWrite = props.canWrite ?? true;
  const canExport = props.canExport ?? true;
  const [scenarios, setScenarios] = useState<ScenarioBrief[] | null>(null);
  const [drafts, setDrafts] = useState<ScenarioBrief[]>([]);
  const [listQuery, setListQuery] = useState("");
  const suites = useSuiteCatalog(props.suites);
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<WhatIfTab>("impact");

  const [impactBusy, setImpactBusy] = useState(false);
  const evalKey = suites.ready ? impactKey(session, suites.names) : null;
  const [report, setReport] = useState<{ key: string; value: ImpactOut } | null>(null);
  const impact = report?.key === evalKey ? report.value : null;
  const [impactErr, setImpactErr] = useState<string | null>(null);

  const [blastDraft, setBlastDraft] = useState<BlastQueryDraft>(emptyBlastDraft);
  const [blastFormErr, setBlastFormErr] = useState<string | null>(null);
  const [blastBusy, setBlastBusy] = useState(false);
  const [blast, setBlast] = useState<BlastRadiusOut | null>(null);
  const [blastErr, setBlastErr] = useState<string | null>(null);

  const [sweepBusy, setSweepBusy] = useState(false);
  const [sweep, setSweep] = useState<SweepOut | null>(null);
  const [sweepErr, setSweepErr] = useState<string | null>(null);

  const [form, setForm] = useState<ScenarioForm>(null);
  const [formName, setFormName] = useState("");
  const [formDescription, setFormDescription] = useState("");
  const [importText, setImportText] = useState("");
  const [editorOpen, setEditorOpen] = useState(false);
  const [editing, setEditing] = useState<{ layer: LayerOut; edits: EditIn[] } | null>(null);

  const [bucket, setBucket] = useState<ImpactBucket>("confirmed");
  const [category, setCategory] = useState<ImpactCategory>("routes");
  const [query, setQuery] = useState("");
  const [detail, setDetail] = useState<Detail | null>(null);

  const sc: ScenarioOut | null = session ? session.scenario : null;
  const stale = sc?.base_state === "stale";
  const editable = sessionEditable(session, canWrite);
  const isDraft = session?.kind === "draft";
  const isWorkspace = sc !== null && !isDraft && !isGithub(sc.origin);

  const refreshScenarios = () => {
    listScenarios()
      .then((res) => setScenarios(res.scenarios))
      .catch(() => setScenarios([]));
    listDrafts()
      .then((res) => setDrafts(res.scenarios))
      .catch(() => setDrafts([]));
  };

  // Open the scenario of the URL.
  useEffect(() => {
    let live = true;
    if (!session && props.initialScenario) {
      getScenario(props.initialScenario)
        .then((s) => live && onSession(sessionOf(s)))
        .catch(() => undefined);
    }
    return () => {
      live = false;
    };
  }, []);

  useEffect(() => {
    setForm(null);
    setEditing(null);
  }, [sc?.scenario]);

  useEffect(refreshScenarios, [sc?.scenario, props.held, stale]);

  const impactRequest = useRef<AbortController | null>(null);
  const runImpact = async () => {
    impactRequest.current?.abort();
    const controller = new AbortController();
    impactRequest.current = controller;
    const { signal } = controller;
    const key = evalKey;
    if (!session || !key || stale) {
      setImpactBusy(false);
      setReport((last) => last?.key === key ? last : null);
      setImpactErr(null);
      return;
    }
    setImpactBusy(true);
    setImpactErr(null);
    try {
      const out = await getImpact(session.scenario.twin.id, {
        against: session.scenario.base,
        suites: suites.request,
        signal,
      });
      if (signal.aborted) return;
      if (out.twin.id !== session.scenario.twin.id || out.against.id !== session.scenario.base) {
        throw new Error("This impact report belongs to another scenario or base snapshot.");
      }
      const evaluated = new Set(out.suites);
      if (suites.request && (evaluated.size !== suites.request.length || suites.request.some(s => !evaluated.has(s)))) {
        throw new Error("This impact report covers different suites.");
      }
      setReport({ key, value: out });
      setCategory(defaultCategory(out));
      const counts = impactCounts(out);
      setBucket(counts.confirmedTotal === 0 && out.uncertain.length > 0 ? "uncertain" : "confirmed");
    } catch (e: unknown) {
      if (signal.aborted) return;
      if (!(e instanceof ApiProblem && e.code === "snapshot_replaced")) setReport(null);
      setImpactErr(errText(e));
    } finally {
      if (!signal.aborted) setImpactBusy(false);
    }
  };

  const blastRequest = useRef(0);
  const handleRunBlast = async () => {
    const built = buildBlastQueryBody(blastDraft, "blast");
    if ("error" in built) {
      setBlastFormErr(built.error);
      return;
    }
    setBlastFormErr(null);
    if (!session) {
      setBlastErr("select a scenario to run blast radius");
      return;
    }
    const request = ++blastRequest.current;
    const expectedTwin = session.scenario.twin.id;
    setBlastBusy(true);
    setBlastErr(null);
    setDetail(null);
    try {
      const out = await runBlastRadius(expectedTwin, built.body, { against: session.scenario.base });
      if (request !== blastRequest.current || out.twin.id !== expectedTwin) return;
      if (!matchesScenarioView(session.scenario, out.scenario_view)) {
        throw new Error("The blast radius belongs to a different or unidentified revision. Reload the scenario.");
      }
      setBlast(out);
    } catch (e: unknown) {
      if (request !== blastRequest.current) return;
      setBlast(null);
      setBlastErr(errText(e));
    } finally {
      if (request === blastRequest.current) setBlastBusy(false);
    }
  };

  const sweepRequest = useRef(0);
  const handleRunSweep = async () => {
    const built = buildBlastQueryBody(blastDraft, "sweep");
    if ("error" in built) {
      setBlastFormErr(built.error);
      return;
    }
    setBlastFormErr(null);
    const targetTwin = sc ? sc.twin.id : twin;
    if (!targetTwin) {
      setSweepErr("select a snapshot to run sweep");
      return;
    }
    const request = ++sweepRequest.current;
    setSweepBusy(true);
    setSweepErr(null);
    setDetail(null);
    try {
      const out = await runSweep(targetTwin, built.body);
      if (request !== sweepRequest.current || out.twin.id !== targetTwin) return;
      if (sc && !matchesScenarioView(sc, out.scenario_view)) {
        throw new Error("The sweep belongs to a different or unidentified revision. Reload the scenario.");
      }
      setSweep(out);
    } catch (e: unknown) {
      if (request !== sweepRequest.current) return;
      setSweep(null);
      setSweepErr(errText(e));
    } finally {
      if (request === sweepRequest.current) setSweepBusy(false);
    }
  };

  // Re-run impact whenever the active session twin or the selected suites change.
  const baseTwin = session?.scenario.twin.id ?? twin;

  useEffect(() => {
    blastRequest.current += 1;
    sweepRequest.current += 1;
    setBlastBusy(false);
    setSweepBusy(false);
    setDetail(null);
    setBlast(null);
    setBlastErr(null);
    setSweep(null);
    setSweepErr(null);
    void runImpact();
    return () => impactRequest.current?.abort();
  }, [evalKey, baseTwin, sc?.revision, stale]);

  /** Runs a write that gives the new state of a scenario, sets it as the session and shows `note`. */
  const write = async (call: () => Promise<ScenarioOut>, note: (s: ScenarioOut) => string): Promise<boolean> => {
    setBusy(true);
    try {
      const out = await call();
      onSession(sessionOf(out));
      refreshScenarios();
      toast(note(out));
      return true;
    } catch (e: unknown) {
      toastProblem(errText(e));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const openScenario = async (item: ScenarioBrief) => {
    setBusy(true);
    try {
      const out = await (item.origin === "draft" ? getDraft(item.scenario) : getScenario(item.scenario));
      onSession(sessionOf(out));
      setEditorOpen(false);
    } catch (e: unknown) {
      toastProblem(errText(e));
    } finally {
      setBusy(false);
    }
  };

  const openForm = (next: ScenarioForm) => {
    setForm((f) => (f === next ? null : next));
    setFormName(next === "meta" && sc ? sc.scenario : "");
    setFormDescription(next === "meta" && sc ? (sc.description ?? "") : "");
    setImportText("");
  };

  const checkedName = (): string | null => {
    const err = scenarioNameError(formName);
    if (err) {
      toastProblem(err);
      return null;
    }
    return formName.trim();
  };

  const handleCreate = async (e: Event) => {
    e.preventDefault();
    const name = checkedName();
    if (!name) return;
    if (await write(() => createScenario({ name, base: twin || null }), (s) => `scenario ${s.scenario} created`)) {
      setForm(null);
      setEditorOpen(true);
    }
  };

  const handleClone = async (e: Event) => {
    e.preventDefault();
    if (!sc) return;
    const name = checkedName();
    if (!name) return;
    if (await write(() => cloneScenario(sc.scenario, { name }), (s) => `cloned to ${s.scenario}`)) setForm(null);
  };

  const handleCloneToDraft = () => {
    if (!sc) return;
    void write(() => createDraft({ clone_from: sc.scenario }), (s) => `draft ${s.scenario} created`);
  };

  const handleMeta = async (e: Event) => {
    e.preventDefault();
    if (!session) return;
    let rename: string | null = null;
    if (!isDraft && formName.trim() !== session.scenario.scenario) {
      rename = checkedName();
      if (!rename) return;
    }
    const body = rename ? { description: formDescription.trim(), rename } : { description: formDescription.trim() };
    if (await write(() => sessionOps(session).patch(body), (s) => `${s.scenario} changed`)) setForm(null);
  };

  const handleImport = async (e: Event) => {
    e.preventDefault();
    const built = importBody(importText, formName, twin || null);
    if ("error" in built) {
      toastProblem(built.error);
      return;
    }
    if (formName.trim() && !checkedName()) return;
    if (await write(() => importScenario(built.body), (s) => `scenario ${s.scenario} imported`)) setForm(null);
  };

  const handleImportFile = (file: File | undefined) => {
    if (!file) return;
    file
      .text()
      .then(setImportText)
      .catch((ex: unknown) => toastProblem(errText(ex)));
  };

  const handleRebase = () => {
    if (!session || !props.held) return;
    const target = props.held;
    void write(() => sessionOps(session).patch({ base: target }), () => `rebased onto ${target}`);
  };

  const handleRevert = (revision: string) => {
    if (!session || !revision) return;
    void write(() => sessionOps(session).revert(revision), () => `reverted to ${revision}`);
  };

  const handleDelete = async (): Promise<boolean> => {
    if (!sc) return false;
    const name = sc.scenario;
    try {
      await deleteScenario(name);
      onSession(null);
      refreshScenarios();
      toast(`scenario ${name} deleted`);
      return true;
    } catch (e: unknown) {
      toastProblem(errText(e));
      return false;
    }
  };

  const handleExportSpec = () => {
    if (!session) return;
    exportSessionSpec(session).catch((e: unknown) => toastProblem(errText(e)));
  };

  const handleAddLayer = async (title: string | null, edits: EditIn[]) => {
    setBusy(true);
    try {
      await addLayerNoted(session, canWrite, isSnapshot(twin) ? twin : null, { title, enabled: true, edits }, (next) => onSession(next, session));
      setEditorOpen(false);
      refreshScenarios();
    } catch (ex: unknown) {
      toastProblem(errText(ex));
    } finally {
      setBusy(false);
    }
  };

  const stageLinkDown = (device: string, iface: string) => {
    const target = `${device}:${iface}`;
    void handleAddLayer(`Link down ${target}`, [{ kind: "state", text: `link-down ${target}` }]);
  };

  const handleEditLayer = async (layer: LayerOut) => {
    if (!session) return;
    setBusy(true);
    try {
      const spec = await sessionOps(session).exportSpec();
      const edits = spec.layers[layer.layer - 1]?.edits;
      if (!edits) {
        toastProblem(`layer ${layer.layer} not found`);
        return;
      }
      setEditorOpen(false);
      setEditing({ layer, edits });
    } catch (ex: unknown) {
      toastProblem(errText(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveLayer = async (title: string | null, edits: EditIn[]) => {
    if (!session || !editing) return;
    const n = editing.layer.layer;
    if (await write(() => sessionOps(session).changeLayer(n, editing.layer.etag, { title, edits }), () => `layer ${n} changed`)) {
      setEditing(null);
    }
  };

  const handleToggleLayer = (layer: LayerOut) => {
    if (!session) return;
    void write(
      () => sessionOps(session).changeLayer(layer.layer, layer.etag, { enabled: !layer.enabled }),
      () => `layer ${layer.layer} ${layer.enabled ? "disabled" : "enabled"}`,
    );
  };

  const handleDeleteLayer = (layer: LayerOut) => {
    if (!session) return;
    void write(() => sessionOps(session).deleteLayer(layer.layer, layer.etag), () => `layer ${layer.layer} removed`);
  };

  const toggleSuite = (name: string) => {
    const next = suites.names.includes(name) ? suites.names.filter((s) => s !== name) : [...suites.names, name];
    props.onSuites(next);
  };

  const counts = useMemo(() => impactCounts(impact), [impact]);
  const previewsByLayer = useMemo(() => {
    const m = new Map<number, PreviewOut[]>();
    for (const p of sc?.previews ?? []) {
      const list = m.get(p.layer);
      if (list) list.push(p);
      else m.set(p.layer, [p]);
    }
    return m;
  }, [sc]);
  const groups = useMemo(() => groupScenarios(scenarios ?? [], drafts, listQuery), [scenarios, drafts, listQuery]);

  const canRebase = editable && sc !== null && props.held !== null && props.held !== sc.base;
  const activeLayers = enabledLayerCount(session);
  const activeKey = sc ? `${isDraft ? "draft" : "named"}:${sc.scenario}` : null;

  const routes = useMemo(
    () => filterByQuery(impact?.confirmed.routes ?? [], query, routeFields),
    [impact, query],
  );
  const sessions = useMemo(
    () => filterByQuery(impact?.confirmed.sessions ?? [], query, (s) => [s.device, s.vrf, s.protocol, s.ospf_version, s.process, s.peer, s.far, s.interface, s.before?.state, s.after?.state]),
    [impact, query],
  );
  const convergence = useMemo(
    () => filterByQuery(impact?.confirmed.convergence ?? [], query, (c) => [c.scope, c.before, c.after, c.detail]),
    [impact, query],
  );
  const assertions = useMemo(
    () => filterByQuery(impact?.confirmed.assertions ?? [], query, (a) => [a.suite, a.assertion, a.claim, a.before, a.after]),
    [impact, query],
  );
  const symmetry = useMemo(
    () => filterByQuery(impact?.confirmed.symmetry ?? [], query, (s) => [s.suite, s.assertion, s.before, s.after, s.detail]),
    [impact, query],
  );

  const resolved = useMemo(
    () => filterByQuery(impact?.confirmed.resolved_unhandled ?? [], query, (r) => [r.device, r.path]),
    [impact, query],
  );

  const meterTotal = Math.max(1, counts.regressions + counts.uncertainItems + Math.max(0, counts.confirmedTotal - counts.regressions) + counts.unchangedDevices);

  const detailPanel = detail ? (
    <DetailPanel
      detail={detail}
      stageBusy={busy}
      onClose={() => setDetail(null)}
      onTracePrefix={stale ? undefined : props.onTracePrefix}
      onTopologyDevice={stale ? undefined : props.onTopologyDevice}
      onTables={stale ? undefined : props.onTables}
      onStageLinkDown={stageLinkDown}
    />
  ) : null;

  const nameForm = (submit: (e: Event) => void, label: string, button: string, placeholder: string) => (
    <form class="whatif-inline-form" onSubmit={submit}>
      <span class="t-label">{label}</span>
      <div class="whatif-scenario-row">
        <input {...NO_FILL}
          type="text"
          class="t-value"
          aria-label="Scenario name"
          value={formName}
          placeholder={placeholder}
          autoFocus
          onInput={(e) => setFormName(e.currentTarget.value)}
        />
        <button type="submit" class="primary" disabled={busy}>
          {button}
        </button>
      </div>
    </form>
  );

  return (
    <div class="whatif-layout">
      <aside class="whatif-sidebar" aria-label="Scenario and layers">
        <Card
          title="Scenarios"
          head={
            canWrite ? (
              <span class="group">
                <button type="button" onClick={() => openForm("new")} disabled={busy} aria-pressed={form === "new"}>
                  <span class="with-icon">
                    <Icon name="add" size={SIZE.iconSmall} />
                    New
                  </span>
                </button>
                <button type="button" onClick={() => openForm("import")} disabled={busy} aria-pressed={form === "import"}>
                  Import JSON
                </button>
              </span>
            ) : undefined
          }
        >
          <div class="whatif-section">
            {canWrite && form === "new" ? nameForm(handleCreate, `New scenario on ${twin || "store"}`, "Create", "isp-failover") : null}

            {canWrite && form === "import" ? (
              <form class="whatif-inline-form" onSubmit={handleImport}>
                <label class="whatif-field">
                  <span class="t-label">File</span>
                  <input type="file" accept="application/json,.json" onChange={(e) => handleImportFile(e.currentTarget.files?.[0])} />
                </label>
                <label class="whatif-field">
                  <span class="t-label">JSON</span>
                  <textarea
                    class="t-value whatif-textarea"
                    value={importText}
                    spellcheck={false}
                    onInput={(e) => setImportText(e.currentTarget.value)}
                  />
                </label>
                <label class="whatif-field">
                  <span class="t-label">Name</span>
                  <input {...NO_FILL} type="text" class="t-value" value={formName} placeholder="isp-failover" onInput={(e) => setFormName(e.currentTarget.value)} />
                </label>
                <div class="group">
                  <button type="submit" class="primary" disabled={busy || !importText.trim()}>
                    Import
                  </button>
                  <button type="button" onClick={() => setForm(null)} disabled={busy}>
                    Cancel
                  </button>
                </div>
              </form>
            ) : null}

            <input {...NO_FILL}
              type="search"
              class="t-value"
              value={listQuery}
              placeholder="Filter scenarios"
              aria-label="Filter scenarios"
              onInput={(e) => setListQuery(e.currentTarget.value)}
            />
            <div class="whatif-scenario-list">
              {scenarios === null ? (
                <Empty>loading</Empty>
              ) : groups.length === 0 ? (
                <Empty>{listQuery.trim() ? "no match" : "no scenarios"}</Empty>
              ) : (
                groups.map((g) => (
                  <div key={g.label} class="whatif-scenario-group" role="group" aria-label={g.label}>
                    <span class="t-label">{g.label}</span>
                    {g.items.map((item) => (
                      <ScenarioRow
                        key={`${item.origin ?? "workspace"}:${item.scenario}`}
                        item={item}
                        active={activeKey === `${item.origin === "draft" ? "draft" : "named"}:${item.scenario}`}
                        busy={busy}
                        onOpen={() => void openScenario(item)}
                      />
                    ))}
                  </div>
                ))
              )}
            </div>
          </div>
        </Card>

        {sc && session ? (
          <Card title={sc.scenario} head={<Pill tone="parameter">{originLabel(sc)}</Pill>}>
            <div class="whatif-section">
              {stale ? (
                <div class="whatif-banner">
                  <Pill tone="drop">needs rebase</Pill>
                  {editable && props.held ? (
                    <button type="button" class="primary" onClick={handleRebase} disabled={busy}>
                      Rebase to latest
                    </button>
                  ) : null}
                </div>
              ) : null}
              <div class="whatif-kv">
                <span class="t-label">base</span>
                <span class="t-value" title={sc.base}>
                  {sc.base}
                </span>
                <span class="t-label">revision</span>
                <span class="t-value">{sc.revision}</span>
                {sc.author ? (
                  <>
                    <span class="t-label">author</span>
                    <span class="t-value">{sc.author}</span>
                  </>
                ) : null}
                {sc.updated_at ? (
                  <>
                    <span class="t-label">updated</span>
                    <span class="t-value">{sc.updated_at}</span>
                  </>
                ) : null}
                {sc.source_ref ? (
                  <>
                    <span class="t-label">branch</span>
                    <span class="t-value">{sc.source_ref}</span>
                  </>
                ) : null}
                {sc.source_sha ? (
                  <>
                    <span class="t-label">commit</span>
                    <span class="t-value" title={sc.source_sha}>
                      {shortSha(sc.source_sha)}
                    </span>
                  </>
                ) : null}
                {sc.pr_url ? (
                  <>
                    <span class="t-label">pull request</span>
                    <a class="t-value" href={sc.pr_url} target="_blank" rel="noreferrer">
                      {sc.pr_number != null ? `#${sc.pr_number}` : sc.pr_url}
                    </a>
                  </>
                ) : null}
              </div>
              {sc.description ? <p class="t-body whatif-description">{sc.description}</p> : null}
              {sc.sync_error ? <Empty problem>{sc.sync_error}</Empty> : null}
              <div class="group whatif-actions">
                {canRebase && !stale ? (
                  <button type="button" onClick={handleRebase} disabled={busy}>
                    Rebase
                  </button>
                ) : null}
                {editable ? (
                  <button type="button" onClick={() => openForm("meta")} disabled={busy} aria-pressed={form === "meta"}>
                    {isDraft ? "Edit description" : "Edit description and name"}
                  </button>
                ) : null}
                {canWrite && !isDraft ? (
                  <button type="button" onClick={() => openForm("clone")} disabled={busy} aria-pressed={form === "clone"}>
                    {isWorkspace ? "Clone" : "Clone to workspace"}
                  </button>
                ) : null}
                {!isDraft ? (
                  <button type="button" onClick={handleCloneToDraft} disabled={busy}>
                    Clone to draft
                  </button>
                ) : null}
                <button type="button" onClick={handleExportSpec} disabled={busy}>
                  Export spec JSON
                </button>
                {editable && sc.revisions.length > 1 ? (
                  <select
                    aria-label="Revert to revision"
                    class="t-body"
                    value=""
                    disabled={busy}
                    onChange={(e) => {
                      const v = e.currentTarget.value;
                      e.currentTarget.value = "";
                      if (v) handleRevert(v);
                    }}
                  >
                    <option value="">Revert</option>
                    <option value="base">base</option>
                    {sc.revisions
                      .slice(0, -1)
                      .reverse()
                      .map((r) => (
                        <option key={r.revision} value={r.revision}>
                          {r.revision} {r.action}
                        </option>
                      ))}
                  </select>
                ) : null}
                {canWrite && isWorkspace ? <DeleteButton name={sc.scenario} named onDelete={handleDelete} /> : null}
              </div>
              {form === "clone" ? nameForm(handleClone, `Clone ${sc.scenario}`, "Clone", `${sc.scenario}-copy`) : null}
              {form === "meta" ? (
                <form class="whatif-inline-form" onSubmit={handleMeta}>
                  {isDraft ? null : (
                    <label class="whatif-field">
                      <span class="t-label">Name</span>
                      <input {...NO_FILL} type="text" class="t-value" value={formName} onInput={(e) => setFormName(e.currentTarget.value)} />
                    </label>
                  )}
                  <label class="whatif-field">
                    <span class="t-label">Description</span>
                    <textarea
                      class="t-value whatif-textarea"
                      value={formDescription}
                      onInput={(e) => setFormDescription(e.currentTarget.value)}
                    />
                  </label>
                  <div class="group">
                    <button type="submit" class="primary" disabled={busy}>
                      Save
                    </button>
                    <button type="button" onClick={() => setForm(null)} disabled={busy}>
                      Cancel
                    </button>
                  </div>
                </form>
              ) : null}
            </div>
          </Card>
        ) : null}

        <Card title="Changes" head={<span class="t-label">{activeLayers} of {sc ? sc.layers.length : 0}</span>}>
          <div class="whatif-section">
            {sc ? (
              <div class="whatif-layers">
                {sc.layers.length === 0 ? (
                  <Empty>no layers</Empty>
                ) : (
                  sc.layers.map((layer) => {
                    const previews = previewsByLayer.get(layer.layer) ?? [];
                    const domains = [...new Set(previews.flatMap((p) => p.impact_domains))];
                    const unhandled = previews.reduce((n, p) => n + p.unhandled_lines.length, 0);
                    const selected = detail?.kind === "layer" && detail.layer.layer === layer.layer;
                    return (
                      <div
                        key={layer.layer}
                        class={`whatif-layer${layer.enabled ? "" : " disabled"}${selected ? " selected" : ""}`}
                        tabIndex={0}
                        role="button"
                        aria-pressed={selected}
                        onClick={() => setDetail({ kind: "layer", layer, previews })}
                        onKeyDown={(e) => {
                          if (e.target !== e.currentTarget) return;
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setDetail({ kind: "layer", layer, previews });
                          }
                        }}
                      >
                        <div class="whatif-layer-head">
                          {editable ? (
                            <input
                              type="checkbox"
                              checked={layer.enabled}
                              aria-label={`Toggle layer ${layer.layer}`}
                              disabled={busy}
                              onClick={(e) => e.stopPropagation()}
                              onChange={() => handleToggleLayer(layer)}
                            />
                          ) : null}
                          <span class="t-index muted">{layer.layer}</span>
                          <span class="whatif-layer-title strong">{layer.title ?? layerKindLabel(layer.edits)}</span>
                          {editable ? (
                            <>
                              <button
                                type="button"
                                class="ghost"
                                disabled={busy}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void handleEditLayer(layer);
                                }}
                              >
                                Edit
                              </button>
                              <button
                                type="button"
                                class="icon small"
                                aria-label={`Remove layer ${layer.layer}`}
                                disabled={busy}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleDeleteLayer(layer);
                                }}
                              >
                                <Icon name="remove" size={SIZE.iconSmall} />
                              </button>
                            </>
                          ) : null}
                        </div>
                        <div class="whatif-layer-edits">
                          {layer.edits.map((ed, i) => (
                            <span key={i} class="t-value whatif-layer-edit">
                              {ed}
                            </span>
                          ))}
                        </div>
                        {domains.length > 0 || unhandled > 0 ? (
                          <div class="whatif-domains">
                            {domains.map((dom) => (
                              <Pill key={dom} tone="parameter">
                                {dom}
                              </Pill>
                            ))}
                            {unhandled > 0 ? <Pill tone="unknown">{unhandled} unhandled</Pill> : null}
                          </div>
                        ) : null}
                      </div>
                    );
                  })
                )}
              </div>
            ) : (
              <Empty>no scenario</Empty>
            )}

            {editing ? (
              <LayerEditor
                key={`${editing.layer.layer}:${editing.layer.etag}`}
                twin={sc ? sc.base : twin}
                initialLayer={editing.layer}
                initialEdits={editing.edits}
                busy={busy}
                onSubmit={(title, edits) => void handleSaveLayer(title, edits)}
                onCancel={() => setEditing(null)}
              />
            ) : editorOpen ? (
              <LayerEditor
                twin={sc ? sc.base : twin}
                busy={busy}
                onSubmit={(title, edits) => void handleAddLayer(title, edits)}
                onCancel={() => setEditorOpen(false)}
              />
            ) : (
              <button type="button" class="ghost" disabled={busy} onClick={() => setEditorOpen(true)}>
                <span class="with-icon">
                  <Icon name="add" size={SIZE.iconSmall} />
                  Add change
                </span>
              </button>
            )}
          </div>
        </Card>

        <Card title="Evaluated against">
          <div class="whatif-section">
            {suites.problem !== null ? (
              <>
                <Empty problem>Suites unavailable. {suites.problem}</Empty>
                <button type="button" onClick={suites.retry}>Retry</button>
              </>
            ) : !suites.catalog ? <Empty>loading suites</Empty> : (
              <>
                {suites.catalog.length === 0 && <Empty>no suites configured</Empty>}
                <label class="whatif-check-row">
                  <span class="whatif-check-left">
                    <input type="checkbox" checked={props.suites === "all"} onChange={() => props.onSuites(props.suites === "all" ? [] : "all")} />
                    <span>All suites</span>
                  </span>
                </label>
                {suites.missing.map((name) => (
                  <label key={name} class="whatif-check-row">
                    <span class="whatif-check-left">
                      <input type="checkbox" checked onChange={() => toggleSuite(name)} />
                      <span class="c-drop">{name} unavailable</span>
                    </span>
                  </label>
                ))}
                {suites.catalog.map((s) => (
                  <label key={s.suite} class="whatif-check-row">
                    <span class="whatif-check-left">
                      <input type="checkbox" checked={suites.names.includes(s.suite)} onChange={() => toggleSuite(s.suite)} />
                      <span class="t-value">{s.suite}</span>
                    </span>
                    <span class="t-index muted">{s.assertions}</span>
                  </label>
                ))}
              </>
            )}
          </div>
        </Card>

        {impact ? (
          <Card title="Scope">
            <div class="whatif-section">
              <div class="whatif-kv">
                <span class="t-label">routes changed</span>
                <span class="t-value">{counts.confirmedRoutes}</span>
                <span class="t-label">sessions changed</span>
                <span class="t-value">{counts.confirmedSessions}</span>
                <span class="t-label">convergence</span>
                <span class="t-value">{counts.confirmedConvergence}</span>
                <span class="t-label">uncertain causes</span>
                <span class="t-value">{counts.uncertainCauses}</span>
                <span class="t-label">unchanged devices</span>
                <span class="t-value">{counts.unchangedDevices}</span>
              </div>
              {!stale && props.onTables ? (
                <button type="button" onClick={() => props.onTables!("fib")}>
                  View RIB / FIB tables
                </button>
              ) : null}
            </div>
          </Card>
        ) : null}
      </aside>

      <PanelLayout fill panel={detailPanel}>
        <div class="whatif-main">
          <div class="whatif-mode-bar">
            <Segmented<WhatIfTab>
              label="What-If mode"
              value={tab}
              options={["impact", "blast", "sweep"]}
              text={(t) => (t === "impact" ? "Impact" : t === "blast" ? "Blast radius" : "Failure sweep")}
              onChange={(next) => {
                setTab(next);
                setDetail(null);
                setBlastFormErr(null);
              }}
            />
          </div>

          {stale && tab === "impact" && impact ? (
            <div class="whatif-banner" role="status">
              Last impact for {sc.base} ({sc.revision}). Read-only. Rebase to run again.
            </div>
          ) : null}
          {stale && (tab !== "impact" || !impact) ? (
            <Empty>The server keeps the latest two snapshots for evaluation. Rebase to run this scenario again.</Empty>
          ) : tab === "impact" ? (
            <>
              {impact && <Card label="Impact summary">
                <div class="whatif-summary">
                  <div class="whatif-counts">
                    <button type="button" class="whatif-count-btn" aria-pressed={bucket === "confirmed"} onClick={() => setBucket("confirmed")}>
                      <span class="t-title">{counts.confirmedTotal}</span>
                      <span class="t-label">confirmed</span>
                    </button>
                    {counts.regressions > 0 ? (
                      <span class="group">
                        <span class="t-value strong c-drop">{counts.regressions}</span>
                        <span class="t-label">regressions</span>
                      </span>
                    ) : null}
                    <button type="button" class="whatif-count-btn" aria-pressed={bucket === "uncertain"} onClick={() => setBucket("uncertain")}>
                      <span class="t-title">{counts.uncertainItems}</span>
                      <span class="t-label">uncertain ({counts.uncertainCauses} {counts.uncertainCauses === 1 ? "cause" : "causes"})</span>
                    </button>
                    <button type="button" class="whatif-count-btn" aria-pressed={bucket === "unchanged"} onClick={() => setBucket("unchanged")}>
                      <span class="t-title">{counts.unchangedDevices}</span>
                      <span class="t-label">unchanged devices</span>
                    </button>
                    {impact?.candidate || impact?.regression ? (
                      <span class="group whatif-gates">
                        {impact.candidate ? (
                          <Pill tone={suiteTone(impact.candidate)}>Candidate {impact.candidate}</Pill>
                        ) : null}
                        {impact.regression ? (
                          <Pill tone={suiteTone(impact.regression)}>Regression gate {impact.regression}</Pill>
                        ) : null}
                      </span>
                    ) : null}
                  </div>
                  {(["before", "after"] as const).map((side) =>
                    impact?.acl_validation?.[side].map((check) => (
                      <div class="t-value">
                        {side} {check.device} IPv4 ACL {check.list} {check.interface} {check.direction}. Check {check.fields.join(", ")}.
                      </div>
                    )),
                  )}
                  {impact?.forwarding?.map((flow) => (
                    <div class="t-value">
                      {flow.suite} / {flow.assertion} {flow.changes?.map((c) => c.replaceAll("_", " ")).join(", ") ?? "incomplete comparison of forwarding causes"}
                    </div>
                  ))}
                  <div class="whatif-meter" aria-hidden="true">
                    {counts.regressions > 0 ? <span class="whatif-meter-seg drop" style={{ width: `${(counts.regressions / meterTotal) * 100}%` }} /> : null}
                    {counts.uncertainItems > 0 ? (
                      <span class="whatif-meter-seg parameter" style={{ width: `${(counts.uncertainItems / meterTotal) * 100}%` }} />
                    ) : null}
                    {counts.confirmedTotal - counts.regressions > 0 ? (
                      <span
                        class="whatif-meter-seg forward"
                        style={{ width: `${((counts.confirmedTotal - counts.regressions) / meterTotal) * 100}%` }}
                      />
                    ) : null}
                    {counts.unchangedDevices > 0 ? (
                      <span class="whatif-meter-seg unchanged" style={{ width: `${(counts.unchangedDevices / meterTotal) * 100}%` }} />
                    ) : null}
                  </div>
                </div>
              </Card>}

              <Card
                flush
                fill
                label="Impact report"
                head={
                  <div class="whatif-toolbar">
                    {!impact ? null : bucket === "confirmed" ? (
                      <Segmented<ImpactCategory>
                        label="Impact category"
                        value={category}
                        options={["routes", "sessions", "convergence", "assertions", "symmetry", "coverage"]}
                        text={(c) => {
                          const n =
                            c === "routes"
                              ? counts.confirmedRoutes
                              : c === "sessions"
                                ? counts.confirmedSessions
                                : c === "convergence"
                                  ? counts.confirmedConvergence
                                  : c === "assertions"
                                    ? counts.confirmedAssertions
                                    : c === "symmetry"
                                      ? counts.confirmedSymmetry
                                      : counts.resolvedUnhandled;
                          return `${c} (${n})`;
                        }}
                        onChange={(c) => {
                          setCategory(c);
                          setDetail(null);
                        }}
                      />
                    ) : (
                      <span class="t-section">{bucket === "uncertain" ? "Uncertain impact by cause" : "Unchanged scope"}</span>
                    )}
                    <input {...NO_FILL}
                      type="search"
                      class="t-value whatif-filter"
                      value={query}
                      placeholder="Filter changes"
                      aria-label="Filter changes"
                      onInput={(e) => setQuery(e.currentTarget.value)}
                    />
                    <span class="whatif-toolbar-end group">
                      <button type="button" class="primary" disabled={!suites.ready || stale || impactBusy || activeLayers === 0} onClick={() => void runImpact()}>
                        {impactBusy ? "Running" : "Run impact"}
                      </button>
                      {canExport && impact ? (
                        <button
                          type="button"
                          onClick={() => downloadJson(`${sc ? sc.scenario : "session"}-impact.json`, impact)}
                        >
                          Export JSON
                        </button>
                      ) : null}
                    </span>
                  </div>
                }
              >
                {impactErr ? (
                  <Empty problem>{impactErr}</Empty>
                ) : impactBusy && !impact ? (
                  <Empty>evaluating impact</Empty>
                ) : !impact ? (
                  <Empty>{activeLayers === 0 ? "enable or add a change to evaluate impact"
                    : suites.problem ? "Retry loading suites to run impact"
                    : !suites.catalog ? "loading suites"
                    : !suites.ready ? "Select suites or choose All suites to run impact"
                    : "no impact report"}</Empty>
                ) : bucket === "confirmed" ? (
                  <ConfirmedTable
                    category={category}
                    routes={routes}
                    sessions={sessions}
                    convergence={convergence}
                    assertions={assertions}
                    symmetry={symmetry}
                    resolved={resolved}
                    detail={detail}
                    onSelect={setDetail}
                  />
                ) : bucket === "uncertain" ? (
                  <UncertainList items={impact.uncertain} query={query} onSelectRoute={(item) => setDetail({ kind: "route", item })} />
                ) : (
                  <UnchangedScope impact={impact} query={query} onTopologyDevice={stale ? undefined : props.onTopologyDevice} />
                )}
              </Card>
            </>
          ) : tab === "blast" ? (
            <>
              <BlastQueryCard
                mode="blast"
                draft={blastDraft}
                onDraft={(next) => {
                  setBlastDraft(next);
                  setBlastFormErr(null);
                }}
                busy={blastBusy}
                canRun={!!session}
                formErr={blastFormErr}
                onRun={() => void handleRunBlast()}
                onExport={canExport && blast ? () => downloadJson(`${sc ? sc.scenario : "session"}-blast-radius.json`, blast) : undefined}
              />
              <BlastReportView
                blast={blast}
                busy={blastBusy}
                error={blastErr}
                hasScenario={!!session}
                selectedCause={detail?.kind === "blast-cause" ? detail.item : null}
                selectedResult={detail?.kind === "blast-result" ? detail.item : null}
                selectedPath={detail?.kind === "blast-path" ? detail.item : null}
                onSelectCause={(item) => setDetail({ kind: "blast-cause", item })}
                onSelectResult={(item) => setDetail({ kind: "blast-result", item })}
                onSelectPath={(item) => setDetail({ kind: "blast-path", item })}
              />
            </>
          ) : (
            <>
              <BlastQueryCard
                mode="sweep"
                draft={blastDraft}
                onDraft={(next) => {
                  setBlastDraft(next);
                  setBlastFormErr(null);
                }}
                busy={sweepBusy}
                canRun={Boolean(sc ? sc.twin.id : twin)}
                formErr={blastFormErr}
                onRun={() => void handleRunSweep()}
                onExport={canExport && sweep ? () => downloadJson(`${sc ? sc.scenario : twin || "session"}-sweep.json`, sweep) : undefined}
              />
              <SweepReportView
                sweep={sweep}
                busy={sweepBusy}
                error={sweepErr}
                stageBusy={busy}
                selectedMember={detail?.kind === "sweep" ? detail.item : null}
                onSelectMember={(item) => setDetail({ kind: "sweep", item })}
                onStageLinkDown={stageLinkDown}
              />
            </>
          )}
        </div>
      </PanelLayout>
    </div>
  );
}

function sessionProtocol(s: SessionChange): string {
  return [s.ospf_version ?? s.protocol, s.process].filter(Boolean).join(" ");
}

function ConfirmedTable(props: {
  category: ImpactCategory;
  routes: RouteChange[];
  sessions: SessionChange[];
  convergence: ConvergenceChange[];
  assertions: AssertionChange[];
  symmetry: SymmetryChange[];
  resolved: NonNullable<ImpactOut["confirmed"]["resolved_unhandled"]>;
  detail: Detail | null;
  onSelect: (d: Detail) => void;
}) {
  if (props.category === "coverage") {
    if (props.resolved.length === 0) return <Empty>no resolved coverage gaps</Empty>;
    return (
      <div class="whatif-table-wrap">
        <table class="whatif-table">
          <thead>
            <tr>
              <th>device</th>
              <th>resolved path</th>
              <th>previous stanzas</th>
              <th>previous lines</th>
            </tr>
          </thead>
          <tbody>
            {props.resolved.map((gap, i) => (
              <tr key={i}>
                <td class="t-value">{gap.device}</td>
                <td class="t-value strong">{gap.path}</td>
                <td class="t-value">{gap.stanzas}</td>
                <td class="t-value">{gap.lines}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  if (props.category === "routes") {
    if (props.routes.length === 0) return <Empty>no route changes</Empty>;
    return (
      <div class="whatif-table-wrap">
        <table class="whatif-table">
          <thead>
            <tr>
              <th>change</th>
              <th>device</th>
              <th>vrf</th>
              <th>table</th>
              <th>prefix</th>
              <th>before</th>
              <th>after</th>
            </tr>
          </thead>
          <tbody>
            {props.routes.map((r, i) => {
              const sel = props.detail?.kind === "route" && props.detail.item === r;
              const open = () => props.onSelect({ kind: "route", item: r });
              return (
                <tr
                  key={i}
                  tabIndex={0}
                  aria-selected={sel}
                  class={sel ? "selected" : undefined}
                  onClick={open}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      open();
                    }
                  }}
                >
                  <td>
                    <Pill tone={changeTone(r.change)}>{r.change}</Pill>
                  </td>
                  <td class="t-value whatif-id">{r.device}</td>
                  <td class="t-value muted whatif-id">{r.vrf}</td>
                  <td class="t-value whatif-id" title={r.function}>{routeTable(r)}</td>
                  <td class="t-value strong whatif-id">{r.prefix}</td>
                  <td class="t-value muted">{routeSideText(r.before)}</td>
                  <td class="t-value">{r.after?.unknown ? <Pill tone="unknown">{r.after.unknown}</Pill> : routeSideText(r.after)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  }
  if (props.category === "sessions") {
    if (props.sessions.length === 0) return <Empty>no session changes</Empty>;
    return (
      <div class="whatif-table-wrap">
        <table class="whatif-table">
          <thead>
            <tr>
              <th>change</th>
              <th>protocol</th>
              <th>device</th>
              <th>vrf</th>
              <th>peer</th>
              <th>before</th>
              <th>after</th>
            </tr>
          </thead>
          <tbody>
            {props.sessions.map((s, i) => {
              const sel = props.detail?.kind === "session" && props.detail.item === s;
              const open = () => props.onSelect({ kind: "session", item: s });
              return (
                <tr
                  key={i}
                  tabIndex={0}
                  aria-selected={sel}
                  class={sel ? "selected" : undefined}
                  onClick={open}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      open();
                    }
                  }}
                >
                  <td>
                    <Pill tone={changeTone(s.change)}>{s.change}</Pill>
                  </td>
                  <td class="t-value whatif-id">{sessionProtocol(s)}</td>
                  <td class="t-value whatif-id">{s.device}</td>
                  <td class="t-value muted whatif-id">{s.vrf}</td>
                  <td class="t-value">{s.far ? `${s.peer} (${s.far})` : s.peer}</td>
                  <td class="t-value muted">{s.before?.state ?? "none"}</td>
                  <td class="t-value">{s.after?.state ?? "none"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  }
  if (props.category === "convergence") {
    if (props.convergence.length === 0) return <Empty>no convergence changes</Empty>;
    return (
      <div class="whatif-table-wrap">
        <table class="whatif-table">
          <thead>
            <tr>
              <th>change</th>
              <th>scope</th>
              <th>before</th>
              <th>after</th>
              <th>detail</th>
            </tr>
          </thead>
          <tbody>
            {props.convergence.map((c, i) => {
              const sel = props.detail?.kind === "convergence" && props.detail.item === c;
              const open = () => props.onSelect({ kind: "convergence", item: c });
              return (
                <tr
                  key={i}
                  tabIndex={0}
                  aria-selected={sel}
                  class={sel ? "selected" : undefined}
                  onClick={open}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      open();
                    }
                  }}
                >
                  <td>
                    <Pill tone={changeTone(c.change)}>{c.change}</Pill>
                  </td>
                  <td class="t-value">{c.scope}</td>
                  <td class="t-value muted">{c.before ?? "none"}</td>
                  <td class="t-value">{c.after ?? "none"}</td>
                  <td class="t-body muted">{c.detail}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  }
  if (props.category === "assertions") {
    if (props.assertions.length === 0) return <Empty>no assertion changes</Empty>;
    return (
      <div class="whatif-table-wrap">
        <table class="whatif-table">
          <thead>
            <tr>
              <th>suite</th>
              <th>assertion</th>
              <th>claim</th>
              <th>before</th>
              <th>after</th>
              <th>evidence</th>
            </tr>
          </thead>
          <tbody>
            {props.assertions.map((a, i) => {
              const sel = props.detail?.kind === "assertion" && props.detail.item === a;
              const open = () => props.onSelect({ kind: "assertion", item: a });
              return (
                <tr
                  key={i}
                  tabIndex={0}
                  aria-selected={sel}
                  class={sel ? "selected" : undefined}
                  onClick={open}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      open();
                    }
                  }}
                >
                  <td class="t-value muted">{a.suite}</td>
                  <td class="t-value strong">{a.assertion}</td>
                  <td class="t-value">{a.claim}</td>
                  <td>
                    <Pill tone={suiteTone(a.before)}>{a.before}</Pill>
                  </td>
                  <td>
                    <Pill tone={suiteTone(a.after)}>{a.after}</Pill>
                  </td>
                  <td class="t-index muted">
                    {a.rows.length}{a.validation?.length ? " changed, " + a.validation.length + " ACL checks" : ""}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  }
  if (props.symmetry.length === 0) return <Empty>no symmetry changes</Empty>;
  return (
    <div class="whatif-table-wrap">
      <table class="whatif-table">
        <thead>
          <tr>
            <th>suite</th>
            <th>assertion</th>
            <th>before</th>
            <th>after</th>
            <th>state</th>
            <th>detail</th>
          </tr>
        </thead>
        <tbody>
          {props.symmetry.map((s, i) => {
            const sel = props.detail?.kind === "symmetry" && props.detail.item === s;
            const open = () => props.onSelect({ kind: "symmetry", item: s });
            return (
              <tr
                key={i}
                tabIndex={0}
                aria-selected={sel}
                class={sel ? "selected" : undefined}
                onClick={open}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    open();
                  }
                }}
              >
                <td class="t-value muted">{s.suite}</td>
                <td class="t-value strong">{s.assertion}</td>
                <td class="t-value muted">{s.before}</td>
                <td class="t-value">{s.after}</td>
                <td>{s.regression ? <Pill tone="drop">regression</Pill> : <Pill tone="parameter">changed</Pill>}</td>
                <td class="t-body muted">{s.detail}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function UncertainList(props: { items: readonly ImpactOut["uncertain"][number][]; query: string; onSelectRoute: (r: RouteChange) => void }) {
  const filtered = props.items.flatMap((u) => {
    const group = filterByQuery([u], props.query, (g) => [g.cause, g.reason, g.needs, ...g.ports, ...g.unhandled.map((x) => `${x.device} ${x.path}`)]);
    if (group.length) return group;
    const routes = filterByQuery(u.routes, props.query, routeFields);
    return routes.length ? [{ ...u, routes, ports: [], unhandled: [] }] : [];
  });
  if (filtered.length === 0) return <Empty>no uncertain impact</Empty>;
  return (
    <div class="whatif-table-wrap">
      <div class="whatif-uncertain">
        {filtered.map((u, i) => (
          <div key={i} class="whatif-cause">
            <div class="whatif-cause-head">
              <Hatch w={SIZE.hatchSquare} h={SIZE.hatchSquare} />
              <Pill tone="unknown">{u.cause}</Pill>
              <span class="strong">{u.reason}</span>
            </div>
            {u.needs ? (
              <div class="t-label">
                needs: <span class="ink">{u.needs}</span>
              </div>
            ) : null}
            {u.ports.length > 0 ? (
              <div class="whatif-tag-list">
                {u.ports.map((p) => (
                  <Pill key={p} tone="muted">
                    {p}
                  </Pill>
                ))}
              </div>
            ) : null}
            {u.unhandled.length > 0 ? (
              <div class="whatif-diff-block">
                {u.unhandled.map((uh, j) => (
                  <div key={j} class="t-value">
                    {uh.device}: {uh.path} ({uh.stanzas} stanzas, {uh.lines} lines)
                  </div>
                ))}
              </div>
            ) : null}
            {u.routes.length > 0 ? (
              <table class="whatif-table">
                <thead>
                  <tr>
                    <th>device</th>
                    <th>vrf</th>
                    <th>table</th>
                    <th>prefix</th>
                    <th>before</th>
                    <th>unknown</th>
                  </tr>
                </thead>
                <tbody>
                  {u.routes.slice(0, 50).map((r, j) => (
                    <tr
                      key={j}
                      tabIndex={0}
                      onClick={() => props.onSelectRoute(r)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          props.onSelectRoute(r);
                        }
                      }}
                    >
                      <td class="t-value whatif-id">{r.device}</td>
                      <td class="t-value muted whatif-id">{r.vrf}</td>
                      <td class="t-value whatif-id" title={r.function}>{routeTable(r)}</td>
                      <td class="t-value strong whatif-id">{r.prefix}</td>
                      <td class="t-value muted">{routeSideText(r.before)}</td>
                      <td class="t-body muted">{r.after?.unknown ?? u.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : null}
          </div>
        ))}
      </div>
    </div>
  );
}

function UnchangedScope(props: { impact: ImpactOut; query: string; onTopologyDevice?: (device: string) => void }) {
  const devices = filterByQuery(props.impact.unchanged.devices, props.query, (d) => [d]);
  const vrfs = filterByQuery(props.impact.unchanged.vrfs, props.query, (v) => [v.device, v.vrf]);
  return (
    <div class="whatif-table-wrap">
      <div class="whatif-unchanged">
        <div class="whatif-section">
          <span class="t-label">Compared</span>
          <div class="whatif-tag-list">
            {props.impact.unchanged.compared.map((c) => (
              <Pill key={c} tone="muted">
                {c}
              </Pill>
            ))}
          </div>
        </div>
        <div class="whatif-section">
          <span class="t-label">Unchanged devices ({devices.length})</span>
          {devices.length === 0 ? (
            <Empty>none</Empty>
          ) : (
            <div class="whatif-tag-list">
              {devices.map((d) =>
                props.onTopologyDevice ? (
                  <button key={d} type="button" class="t-value" onClick={() => props.onTopologyDevice!(d)}>
                    {d}
                  </button>
                ) : (
                  <Pill key={d} tone="muted">
                    {d}
                  </Pill>
                ),
              )}
            </div>
          )}
        </div>
        {vrfs.length > 0 ? (
          <div class="whatif-section">
            <span class="t-label">Unchanged VRFs on affected devices ({vrfs.length})</span>
            <div class="whatif-tag-list">
              {vrfs.map((v, i) => (
                <Pill key={i} tone="muted">
                  {v.device}/{v.vrf}
                </Pill>
              ))}
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}

function DetailPanel(props: {
  detail: Detail;
  stageBusy: boolean;
  onClose: () => void;
  onTracePrefix?: (prefix: string) => void;
  onTopologyDevice?: (device: string) => void;
  onTables?: (table: string, filters?: Record<string, string>) => void;
  onStageLinkDown: (device: string, iface: string) => void;
}) {
  const d = props.detail;
  if (d.kind === "route") {
    const r = d.item;
    const hasFoot = Boolean(props.onTracePrefix || props.onTopologyDevice || props.onTables);
    return (
      <Panel
        title={<span class="t-value strong">{r.prefix}</span>}
        label="Route change"
        onClose={props.onClose}
        foot={
          hasFoot ? (
            <>
              {props.onTracePrefix ? (
                <button type="button" onClick={() => props.onTracePrefix!(r.prefix)}>
                  Trace prefix
                </button>
              ) : null}
              {props.onTopologyDevice ? (
                <button type="button" onClick={() => props.onTopologyDevice!(r.device)}>
                  Topology
                </button>
              ) : null}
              {props.onTables ? (
                <button type="button" onClick={() => props.onTables!("fib", { device: r.device })}>
                  FIB table
                </button>
              ) : null}
            </>
          ) : undefined
        }
      >
        <div class="whatif-detail">
          <div class="whatif-kv">
            <span class="t-label">change</span>
            <Pill tone={changeTone(r.change)}>{r.change}</Pill>
            <span class="t-label">device</span>
            <span class="t-value">{r.device}</span>
            <span class="t-label">vrf</span>
            <span class="t-value">{r.vrf}</span>
            <span class="t-label">function</span>
            <span class="t-value">{r.function}</span>
          </div>
          <div class="whatif-section">
            <span class="t-label">Before</span>
            <div class="whatif-diff-block t-value">{routeSideText(r.before)}</div>
          </div>
          <div class="whatif-section">
            <span class="t-label">After</span>
            <div class="whatif-diff-block t-value">{routeSideText(r.after)}</div>
          </div>
        </div>
      </Panel>
    );
  }
  if (d.kind === "session") {
    const s = d.item;
    return (
      <Panel
        title={<span class="t-value strong">{s.device} {sessionProtocol(s)}</span>}
        label="Session change"
        onClose={props.onClose}
        foot={
          props.onTopologyDevice ? (
            <button type="button" onClick={() => props.onTopologyDevice!(s.device)}>
              Topology
            </button>
          ) : undefined
        }
      >
        <div class="whatif-detail">
          <div class="whatif-kv">
            <span class="t-label">change</span>
            <Pill tone={changeTone(s.change)}>{s.change}</Pill>
            <span class="t-label">vrf</span>
            <span class="t-value">{s.vrf}</span>
            <span class="t-label">peer</span>
            <span class="t-value">{s.peer}</span>
            {s.far ? (
              <>
                <span class="t-label">far device</span>
                <span class="t-value">{s.far}</span>
              </>
            ) : null}
            {s.interface ? (
              <>
                <span class="t-label">interface</span>
                <span class="t-value">{s.interface}</span>
              </>
            ) : null}
          </div>
          <div class="whatif-section">
            <span class="t-label">Before</span>
            <div class="whatif-diff-block t-value">
              {s.before ? `${s.before.state} (${s.before.cause})` : "none"}
            </div>
          </div>
          <div class="whatif-section">
            <span class="t-label">After</span>
            <div class="whatif-diff-block t-value">
              {s.after ? `${s.after.state} (${s.after.cause})` : "none"}
            </div>
          </div>
        </div>
      </Panel>
    );
  }
  if (d.kind === "convergence") {
    const c = d.item;
    return (
      <Panel title={<span class="t-value strong">{c.scope}</span>} label="Convergence change" onClose={props.onClose}>
        <div class="whatif-detail">
          <div class="whatif-kv">
            <span class="t-label">change</span>
            <Pill tone={changeTone(c.change)}>{c.change}</Pill>
            <span class="t-label">before</span>
            <span class="t-value">{c.before ?? "none"}</span>
            <span class="t-label">after</span>
            <span class="t-value">{c.after ?? "none"}</span>
          </div>
          <div class="whatif-diff-block t-body">{c.detail}</div>
        </div>
      </Panel>
    );
  }
  if (d.kind === "assertion") {
    const a = d.item;
    return (
      <Panel title={<span class="t-value strong">{a.assertion}</span>} label="Assertion change" onClose={props.onClose}>
        <div class="whatif-detail">
          <div class="whatif-kv">
            <span class="t-label">suite</span>
            <span class="t-value">{a.suite}</span>
            <span class="t-label">claim</span>
            <span class="t-value">{a.claim}</span>
            <span class="t-label">expect</span>
            <Pill tone={suiteTone(a.expect)}>{a.expect}</Pill>
            <span class="t-label">before</span>
            <Pill tone={suiteTone(a.before)}>{a.before}</Pill>
            <span class="t-label">after</span>
            <Pill tone={suiteTone(a.after)}>{a.after}</Pill>
          </div>
          {a.validation?.map((check) => (
            <div class="whatif-diff-block">
              <div>{check.subject} {check.detail}</div>
              <div class="t-value muted">{check.provenance.join(", ")}</div>
            </div>
          ))}
          {a.rows.length > 0 ? (
            <div class="whatif-section">
              <span class="t-label">Changed evidence ({a.rows.length})</span>
              <div class="whatif-diff-block">
                {a.rows.slice(0, 40).map((ev, i) => (
                  <div key={i} class="t-value">
                    <Pill tone={changeTone(ev.change)}>{ev.change}</Pill> {ev.row.subject} {ev.row.detail || ev.row.reason}
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      </Panel>
    );
  }
  if (d.kind === "symmetry") {
    const s = d.item;
    return (
      <Panel title={<span class="t-value strong">{s.assertion}</span>} label="Symmetry change" onClose={props.onClose}>
        <div class="whatif-detail">
          <div class="whatif-kv">
            <span class="t-label">suite</span>
            <span class="t-value">{s.suite}</span>
            <span class="t-label">before</span>
            <span class="t-value">{s.before}</span>
            <span class="t-label">after</span>
            <span class="t-value">{s.after}</span>
            <span class="t-label">regression</span>
            <Pill tone={s.regression ? "drop" : "parameter"}>{s.regression ? "yes" : "no"}</Pill>
          </div>
          <div class="whatif-diff-block t-body">{s.detail}</div>
        </div>
      </Panel>
    );
  }
  if (d.kind === "blast-cause") {
    const c = d.item;
    const fields = packetSetFields(c.packets);
    const focusDevice = c.device ?? c.after_devices[0] ?? c.before_devices[0] ?? null;
    const moreEntries = Math.max(0, c.entry_points_total - c.entry_points.length);
    return (
      <Panel
        title={c.device ? <span class="t-value strong">{c.device}</span> : <span class="strong">Forwarding cause</span>}
        label="Forwarding cause"
        onClose={props.onClose}
        foot={
          focusDevice && props.onTopologyDevice ? (
            <button type="button" onClick={() => props.onTopologyDevice!(focusDevice)}>
              Topology
            </button>
          ) : undefined
        }
      >
        <div class="whatif-detail">
          <div class="whatif-kv">
            <span class="t-label">impact</span>
            <Pill tone={impactTone(c.impact)}>{c.impact}</Pill>
            <span class="t-label">before</span>
            <Pill tone={verdictTone(c.before)}>{c.before}</Pill>
            <span class="t-label">after</span>
            <Pill tone={verdictTone(c.after)}>{c.after}</Pill>
            <span class="t-label">flows</span>
            <span class="t-value">{c.flow_count}</span>
            <span class="t-label">entry points</span>
            <span class="t-value">{c.entry_points_total}</span>
            {c.device ? (
              <>
                <span class="t-label">device</span>
                <span class="t-value">{c.device}</span>
              </>
            ) : null}
            {c.function ? (
              <>
                <span class="t-label">function</span>
                <span class="t-value">{c.function}</span>
              </>
            ) : null}
          </div>
          {c.flood ? (
            <div class="whatif-section">
              <span class="t-label">Collapsed flood</span>
              <div class="whatif-diff-block t-body">
                {c.flood.device ? `${c.flood.device} ` : ""}
                {c.flood.function}, flooded across {c.flood.ports} {c.flood.ports === 1 ? "port" : "ports"}
              </div>
            </div>
          ) : null}
          <div class="whatif-section">
            <span class="t-label">Before</span>
            <div class="whatif-diff-block">
              <Pill tone={verdictTone(c.before)}>{c.before_detail ? `${c.before} (${c.before_detail})` : c.before}</Pill>
              <span class="t-value whatif-path-chain">{c.before_devices.join(" -> ") || "none"}</span>
              {c.before_step ? (
                <span class="t-body muted">
                  step {c.before_step.index}: {c.before_step.device ? `${c.before_step.device} ` : ""}
                  {c.before_step.function} ({c.before_step.reason.detail || c.before_step.outcome})
                </span>
              ) : null}
            </div>
          </div>
          <div class="whatif-section">
            <span class="t-label">After</span>
            <div class="whatif-diff-block">
              <Pill tone={verdictTone(c.after)}>{c.after_detail ? `${c.after} (${c.after_detail})` : c.after}</Pill>
              <span class="t-value whatif-path-chain">{c.after_devices.join(" -> ") || "none"}</span>
              {c.after_step ? (
                <span class="t-body muted">
                  step {c.after_step.index}: {c.after_step.device ? `${c.after_step.device} ` : ""}
                  {c.after_step.function} ({c.after_step.reason.detail || c.after_step.outcome})
                </span>
              ) : null}
            </div>
          </div>
          {fields.length > 0 ? (
            <div class="whatif-section">
              <span class="t-label">Packets</span>
              <div class="whatif-kv-wide">
                {fields.map(([k, v]) => (
                  <>
                    <span class="t-label">{k}</span>
                    <span class="t-value whatif-packets">{v}</span>
                  </>
                ))}
              </div>
            </div>
          ) : null}
          {c.entry_points.length > 0 ? (
            <div class="whatif-section">
              <span class="t-label">Entry points ({c.entry_points_total})</span>
              <div class="whatif-tag-list">
                {c.entry_points.map((ep) => (
                  <Pill key={ep} tone="muted">
                    {ep}
                  </Pill>
                ))}
                {moreEntries > 0 ? <span class="t-label muted">and {moreEntries} more</span> : null}
              </div>
            </div>
          ) : null}
        </div>
      </Panel>
    );
  }
  if (d.kind === "blast-result") {
    const r = d.item;
    const fields = packetSetFields(r.packets);
    return (
      <Panel title={<span class="strong">Changed result</span>} label="Changed result" onClose={props.onClose}>
        <div class="whatif-detail">
          <div class="whatif-section">
            <span class="t-label">Packets</span>
            <div class="whatif-kv-wide">
              {fields.map(([k, v]) => (
                <>
                  <span class="t-label">{k}</span>
                  <span class="t-value whatif-packets">{v}</span>
                </>
              ))}
            </div>
          </div>
          <div class="whatif-section">
            <span class="t-label">Before</span>
            <div class="whatif-diff-block">
              <Pill tone={verdictTone(summaryResultKind(r.before))}>{summaryResultText(r.before)}</Pill>
            </div>
          </div>
          <div class="whatif-section">
            <span class="t-label">After</span>
            <div class="whatif-diff-block">
              <Pill tone={verdictTone(summaryResultKind(r.after))}>{summaryResultText(r.after)}</Pill>
            </div>
          </div>
        </div>
      </Panel>
    );
  }
  if (d.kind === "blast-path") {
    const p = d.item;
    const focusDevice = p.path.step?.device ?? p.path.devices[0] ?? null;
    return (
      <Panel
        title={<span class="strong">Path branch {p.path.index}</span>}
        label="Changed path"
        onClose={props.onClose}
        foot={
          focusDevice && props.onTopologyDevice ? (
            <button type="button" onClick={() => props.onTopologyDevice!(focusDevice)}>
              Topology
            </button>
          ) : undefined
        }
      >
        <div class="whatif-detail">
          <div class="whatif-kv">
            <span class="t-label">change</span>
            <Pill tone={changeTone(p.change)}>{p.change}</Pill>
            <span class="t-label">reply changed</span>
            <Pill tone={p.reply_changed ? "parameter" : "muted"}>{p.reply_changed ? "yes" : "no"}</Pill>
            {p.first_step !== null && p.first_step !== undefined ? (
              <>
                <span class="t-label">first diverging step</span>
                <span class="t-value">{p.first_step}</span>
              </>
            ) : null}
          </div>
          {p.before ? (
            <div class="whatif-section">
              <span class="t-label">Before</span>
              <div class="whatif-diff-block">
                <Pill tone={verdictTone(p.before.verdict.kind)}>{p.before.verdict.kind}</Pill>
                <span class="t-value whatif-path-chain">{p.before.devices.join(" -> ") || "none"}</span>
                {p.before.step ? (
                  <span class="t-body muted">
                    step {p.before.step.index}: {p.before.step.device ? `${p.before.step.device} ` : ""}
                    {p.before.step.function} ({p.before.step.reason.detail || p.before.step.outcome})
                  </span>
                ) : null}
              </div>
            </div>
          ) : null}
          <div class="whatif-section">
            <span class="t-label">{p.change === "removed" ? "Removed path" : "After"}</span>
            <div class="whatif-diff-block">
              <Pill tone={verdictTone(p.path.verdict.kind)}>{p.path.verdict.kind}</Pill>
              <span class="t-value whatif-path-chain">{p.path.devices.join(" -> ") || "none"}</span>
              {p.path.step ? (
                <span class="t-body muted">
                  step {p.path.step.index}: {p.path.step.device ? `${p.path.step.device} ` : ""}
                  {p.path.step.function} ({p.path.step.reason.detail || p.path.step.outcome})
                </span>
              ) : null}
            </div>
          </div>
        </div>
      </Panel>
    );
  }
  if (d.kind === "sweep") {
    const m = d.item;
    return (
      <Panel
        title={
          <span class="t-value strong">
            {m.device}:{m.interface}
          </span>
        }
        label="Sweep link failure"
        onClose={props.onClose}
        foot={
          <>
            <button type="button" class="primary" disabled={props.stageBusy} onClick={() => props.onStageLinkDown(m.device, m.interface)}>
              Stage link-down
            </button>
            {props.onTopologyDevice ? (
              <button type="button" onClick={() => props.onTopologyDevice!(m.device)}>
                Topology
              </button>
            ) : null}
          </>
        }
      >
        <div class="whatif-detail">
          <div class="whatif-kv">
            <span class="t-label">result</span>
            <Pill tone={m.result === "changed" ? "parameter" : m.result === "refused" ? "drop" : m.result === "unknown" ? "unknown" : "deliver"}>{m.result}</Pill>
            <span class="t-label">layer</span>
            <span class="t-value">{m.layers?.join(", ") || m.layer}</span>
            <span class="t-label">far</span>
            <span class="t-value">{m.far.join(", ") || "none"}</span>
            <span class="t-label">changed results</span>
            <span class="t-value">{m.changed_total}</span>
            {m.forwarding?.length ? <>
              <span class="t-label">forwarding</span>
              <span class="t-value">{m.forwarding.map((c) => c.replaceAll("_", " ")).join(", ")}</span>
            </> : null}
            <span class="t-label">path changes</span>
            <span class="t-value">
              {m.paths.changed} changed, {m.paths.added} added, {m.paths.removed} removed
            </span>
          </div>
          {m.detail ? (
            <div class="whatif-section">
              <span class="t-label">Detail</span>
              <div class="whatif-diff-block t-body c-drop">{m.detail}</div>
            </div>
          ) : null}
          {m.symmetry ? (
            <div class="whatif-section">
              <span class="t-label">Symmetry</span>
              <div class="whatif-kv">
                <span class="t-label">before</span>
                <span class="t-value">{m.symmetry.before}</span>
                <span class="t-label">after</span>
                <span class="t-value">{m.symmetry.after}</span>
                <span class="t-label">regressions</span>
                <span class={`t-value${m.symmetry.regressions_total > 0 ? " c-drop strong" : ""}`}>{m.symmetry.regressions_total}</span>
              </div>
              {m.symmetry.regressions.length > 0 ? (
                <div class="whatif-diff-block">
                  {m.symmetry.regressions.slice(0, 20).map((reg, i) => (
                    <div key={i} class="t-value">
                      {reg.subject}: {reg.detail || reg.reason}
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}
          {m.changed.length > 0 ? (
            <div class="whatif-section">
              <span class="t-label">Changed results ({m.changed_total})</span>
              <div class="whatif-diff-block">
                {m.changed.slice(0, 20).map((c, i) => (
                  <div key={i} class="t-value">
                    {packetSetSummary(c.packets)}: {summaryResultText(c.before)} to {summaryResultText(c.after)}
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      </Panel>
    );
  }
  // Layer preview detail
  const { layer, previews } = d;
  return (
    <Panel title={<span class="strong">Layer {layer.layer}: {layer.title ?? layerKindLabel(layer.edits)}</span>} label="Layer details" onClose={props.onClose}>
      <div class="whatif-detail">
        <div class="whatif-kv">
          <span class="t-label">enabled</span>
          <Pill tone={layer.enabled ? "deliver" : "muted"}>{layer.enabled ? "yes" : "no"}</Pill>
          <span class="t-label">author</span>
          <span class="t-value">{layer.author}</span>
        </div>
        <div class="whatif-section">
          <span class="t-label">Edits</span>
          <div class="whatif-diff-block">
            {layer.edits.map((e, i) => (
              <div key={i} class="t-value">
                {e}
              </div>
            ))}
          </div>
        </div>
        {previews.map((p, i) => (
          <div key={i} class="whatif-section">
            <span class="t-label">
              Preview: {p.device} (edit {p.edit})
            </span>
            {p.impact_domains.length > 0 ? (
              <div class="whatif-tag-list">
                {p.impact_domains.map((dom) => (
                  <Pill key={dom} tone="parameter">
                    {dom}
                  </Pill>
                ))}
              </div>
            ) : null}
            <div class="whatif-diff-block t-value">
              {p.stanzas_added.map((s, j) => (
                <div key={`a${j}`} class="whatif-diff-add">
                  + {s.join(" / ")}
                </div>
              ))}
              {p.stanzas_modified.map((s, j) => (
                <div key={`m${j}`} class="whatif-diff-mod">
                  ~ {s.join(" / ")}
                </div>
              ))}
              {p.stanzas_removed.map((s, j) => (
                <div key={`r${j}`} class="whatif-diff-del">
                  - {s.join(" / ")}
                </div>
              ))}
              {p.stanzas_added.length === 0 && p.stanzas_modified.length === 0 && p.stanzas_removed.length === 0 ? (
                <span class="muted">no stanza diff</span>
              ) : null}
            </div>
            {p.unhandled_lines.length > 0 ? (
              <div class="whatif-section">
                <span class="t-label">Unhandled lines</span>
                <div class="whatif-diff-block t-value">
                  {p.unhandled_lines.map((u, j) => (
                    <div key={j}>
                      line {u.line}: {u.path}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        ))}
      </div>
    </Panel>
  );
}
