// The page: the frame with the top bar, and the views. The
// page holds the query of the Trace view and its answer.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiProblem, type ServerTiming, type TwinRef, createQuery, deleteDraft, getCatalog, getDraft, getQuery, getScenario, getSourceLines, getTwin, listTwins, onReplaced, promoteDraft } from "./api/client";
import type { Me, PathAnswer, SetAnswer, Span, TableDef, Twin } from "./api/types";
import { AdminView } from "./admin/AdminView";
import { TokensView } from "./auth/TokensView";
import { allowsTable, hasScope } from "./auth/model";
import { CoverageView } from "./coverage/CoverageView";
import { InventoryView } from "./inventory/InventoryView";
import { TraceView } from "./ladder/Trace";
import { Card, Empty } from "./page/Card";
import { navFor, type View } from "./page/frame";
import { ToastHost } from "./page/Toast";
import { toast } from "./page/notes";
import { TopBar } from "./page/TopBar";
import { deviceTopologySearch, draftOf, functionsSearch, isSnapshot, newerRun, pinnedRun, queryOf, scenarioOf, tableSearch, topologySearch, twinState, twinStateText, viewOf, viewSearch, whatIfSearch, withDraft, withTwin } from "./page/url";
import { type Fields, fieldsOf, requestBody } from "./page/query";
import { TablesView } from "./tables/TablesView";
import { TopologyView } from "./topology/TopologyView";
import { type Prefs, applyTheme, loadPrefs, savePrefs } from "./theme";
import { WhatIfBar } from "./whatif/WhatIfBar";
import { WhatIfView } from "./whatif/WhatIfView";
import { type EditIn, type WhatIfMode, type WhatIfSession, activeTwinId, draftOfTwin, enabledLayerCount, parseEditsOverlay, sessionOf } from "./whatif/model";
import { addLayerOrDraft, exportSessionSpec, storeDraft, storedDraft } from "./whatif/ops";

interface Result {
  twin: string;
  qid: string;
  out: PathAnswer | SetAnswer;
  /** The round trip of the query in ms, and the timing that the server gives. */
  ms: number;
  timing: ServerTiming;
  down: string[];
}

/** The time between 2 reads of the twin list, for a newer run of the store. */
const TWINS_POLL_MS = 60_000;

/** Sets the twin of the URL of the page and keeps its other parameters. */
function replaceUrlTwin(id: string) {
  const u = new URLSearchParams(window.location.search);
  u.set("twin", id);
  window.history.replaceState(null, "", `?${u.toString()}`);
}

/** True for the problem of a snapshot that a newer snapshot replaced. */
function replaced(e: unknown): boolean {
  return e instanceof ApiProblem && e.code === "snapshot_replaced";
}

/** The time of a query: the round trip, then the engine time or a cache hit. */
export function timingText(ms: number, t: ServerTiming): string {
  const fmt = (x: number) => (x < 10 ? x.toFixed(1) : String(Math.round(x)));
  const server = t.engineMs !== null ? `, engine ${fmt(t.engineMs)} ms` : t.cacheHit ? ", cache hit" : "";
  return `round trip ${fmt(ms)} ms${server}`;
}

function readUrl(): { twin: string | null; q: string | null } {
  const u = new URLSearchParams(window.location.search);
  return { twin: u.get("twin"), q: u.get("q") };
}

/**
 * The views of the page. `user` is the signed-in user, or null on a server
 * with no sign-in, which has no view Tokens or Settings.
 */
export function App(props: { user?: Me | null; onSignOut?: () => void } = {}) {
  const user = props.user ?? null;
  const navViews = useMemo(() => navFor(user), [user]);
  const canManageTokens = user !== null && hasScope(user, "rsim.tokens.own");
  const canAdmin = user !== null && hasScope(user, "rsim.admin");
  const canQuery = hasScope(user, "rsim.twin.query");
  const canTopology = hasScope(user, "rsim.twin.topology");
  const canTables = hasScope(user, "rsim.twin.tables");
  const canSources = hasScope(user, "rsim.twin.sources");
  const canExport = hasScope(user, "rsim.twin.export");
  const canWhatIfRead = hasScope(user, "rsim.whatif.read");
  const canWhatIfWrite = hasScope(user, "rsim.whatif.write");
  const canInvRead = hasScope(user, "rsim.inventory.read");
  const canInvWrite = hasScope(user, "rsim.inventory.write");
  const canInvCollect = hasScope(user, "rsim.inventory.collect");
  const canDevices = allowsTable(user, "devices");
  const canFunctions = allowsTable(user, "functions");
  const canCoverageTable = allowsTable(user, "coverage");
  const canNeighbours = allowsTable(user, "neighbours");
  const canGuests = allowsTable(user, "guests");
  const canAttachments = allowsTable(user, "attachments");
  const canFib = allowsTable(user, "fib");

  const [prefs, setPrefs] = useState<Prefs>(loadPrefs);
  const [twins, setTwins] = useState<TwinRef[]>([]);
  // Whether the first list of the twins came.
  const [listed, setListed] = useState(false);
  // The problem of the last failed read of the twin list before the first list came.
  const [twinsProblem, setTwinsProblem] = useState<string | null>(null);
  const [twin, setTwin] = useState<string>(readUrl().twin ?? "");
  const [info, setInfo] = useState<Twin | null>(null);
  const [fields, setFields] = useState<Fields>({});
  const [result, setResult] = useState<Result | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const rerunning = useRef(false);
  // The view of the URL: Trace with no view parameter, else the view of the parameter `view`.
  const [search, setSearch] = useState(window.location.search);
  const [catalog, setCatalog] = useState<TableDef[] | null>(null);
  const [whatIfSession, setWhatIfSession] = useState<WhatIfSession | null>(null);
  const [whatIfMode, setWhatIfMode] = useState<WhatIfMode>("scenario");
  const [whatIfSuites, setWhatIfSuites] = useState<string[]>([]);
  // Whether the read of the draft of the URL or of the session storage is done.
  const [draftRestored, setDraftRestored] = useState(false);
  const sessionRef = useRef<WhatIfSession | null>(null);
  sessionRef.current = whatIfSession;
  const urlView = viewOf(search);
  const view: View | null =
    urlView === "Tokens"
      ? canManageTokens
        ? "Tokens"
        : (navViews[0] ?? null)
      : urlView === "Settings"
        ? canAdmin
          ? "Settings"
          : (navViews[0] ?? (canManageTokens ? "Tokens" : null))
        : navViews.includes(urlView)
          ? urlView
          : (navViews[0] ?? (canManageTokens ? "Tokens" : null));
  // The twin when it can answer, else empty, and the text of a twin that cannot.
  const state = twinState(listed ? twins : null, twin);
  const usable = state === "ready" ? twin : "";
  const evalTwin = activeTwinId(usable, whatIfSession, whatIfMode);
  const whatIfCount = enabledLayerCount(whatIfSession);
  const whatIfOverlay = useMemo(
    () => (whatIfSession && whatIfMode === "scenario" ? parseEditsOverlay(whatIfSession) : null),
    [whatIfSession, whatIfMode],
  );
  const stateText = twinStateText(state);

  useEffect(() => {
    if (!canTables || view !== "Tables" || catalog) return;
    getCatalog()
      .then((c) => setCatalog(c.tables))
      .catch((e: unknown) => setProblem(String(e instanceof Error ? e.message : e)));
  }, [canTables, view, catalog]);

  function navigate(next: string) {
    if (next === window.location.search) return;
    window.history.pushState(null, "", next || "/");
    setSearch(next);
  }

  useEffect(() => {
    applyTheme(prefs);
    if (prefs.theme !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const on = () => applyTheme(prefs);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [prefs]);

  // Until the first list comes, each navigation reads the twin list again.
  useEffect(() => {
    if (listed) return;
    let live = true;
    listTwins()
      .then((list) => {
        if (!live) return;
        setTwins(list);
        setListed(true);
        setTwinsProblem(null);
        setTwin((t) => t || list[0]?.id || "");
      })
      .catch((e: unknown) => {
        if (!live) return;
        const text = String(e instanceof Error ? e.message : e);
        setTwinsProblem(text);
        setProblem(text);
      });
    return () => {
      live = false;
    };
  }, [listed, search]);

  useEffect(() => {
    if (!usable) return;
    getTwin(usable)
      .then((t) => setInfo(t.twin))
      .catch(() => setInfo(null));
  }, [usable]);

  /**
   * Sets the active session. A session of another scenario selects the
   * suites that the scenario declares, when it declares any.
   */
  function applySession(s: WhatIfSession | null) {
    const prev = sessionRef.current;
    if (s && s.scenario.scenario !== prev?.scenario.scenario && (s.scenario.suites ?? []).length > 0) {
      setWhatIfSuites([...(s.scenario.suites ?? [])]);
    }
    sessionRef.current = s;
    setWhatIfSession(s);
    if (s) setWhatIfMode("scenario");
  }

  useEffect(() => {
    // The draft of the URL, of the twin of the URL or of the session storage.
    const u = new URLSearchParams(window.location.search);
    const name = canWhatIfRead ? (draftOf(window.location.search) ?? draftOfTwin(u.get("twin") ?? "") ?? storedDraft()) : null;
    if (!name) {
      setDraftRestored(true);
      return;
    }
    getDraft(name)
      .then((sc) => {
        if (!sessionRef.current) applySession(sessionOf(sc));
      })
      .catch(() => storeDraft(null))
      .finally(() => setDraftRestored(true));
  }, []);

  const activeDraft = whatIfSession?.kind === "draft" ? whatIfSession.scenario.scenario : null;
  useEffect(() => {
    if (!draftRestored) return;
    storeDraft(activeDraft);
    const next = withDraft(window.location.search, activeDraft);
    if (next !== window.location.search) {
      window.history.replaceState(null, "", next || "/");
      setSearch(next);
    }
  }, [activeDraft, draftRestored, search]);

  async function load(t: string, qid: string, since: number = performance.now(), down: readonly string[] = []) {
    if (!canQuery) return;
    setBusy(true);
    setProblem(null);
    try {
      const { out, timing } = await getQuery(t, qid, down);
      // A twin with `down` is addressed by its base snapshot plus `down`.
      const resultTwin = down.length > 0 ? out.twin.base : out.twin.id;
      setResult({ twin: resultTwin, qid, out, ms: performance.now() - since, timing, down: [...down] });
      // A query on the store pins the page to the run of its answer.
      if (resultTwin !== t && !whatIfSession) {
        setTwin(resultTwin);
        replaceUrlTwin(resultTwin);
      }
      setFields(fieldsOf(out.query as unknown as Record<string, unknown>));
    } catch (e) {
      if (replaced(e) && t !== "store") {
        await rerun(t, qid, since, down);
        return;
      }
      setResult(null);
      setProblem(e instanceof ApiProblem ? `query refused: ${e.detail}` : String(e));
    } finally {
      setBusy(false);
    }
  }

  /** Reads the twin list again, for the mark of the twin selector. */
  function refreshTwins() {
    listTwins()
      .then(setTwins)
      .catch(() => undefined);
  }

  /** Runs the query again on the newest snapshot after its snapshot is replaced. */
  async function rerun(old: string, qid: string, since: number = performance.now(), down: readonly string[] = []) {
    if (rerunning.current) return;
    rerunning.current = true;
    toast(`${old} replaced`);
    refreshTwins();
    try {
      await load("store", qid, since, down);
    } finally {
      rerunning.current = false;
    }
  }

  useEffect(() => {
    // A page whose run is replaced moves to the newest built run.
    onReplaced(() => {
      listTwins()
        .then((list) => {
          setTwins(list);
          setTwin((t) => (isSnapshot(t) ? pinnedRun(list, "store") : t));
        })
        .catch(() => undefined);
    });
    const poll = window.setInterval(refreshTwins, TWINS_POLL_MS);
    return () => {
      onReplaced(null);
      window.clearInterval(poll);
    };
  }, []);

  useEffect(() => {
    // The alias `store` pins the page to the newest built run.
    const run = pinnedRun(twins, twin);
    if (run === twin) return;
    setTwin(run);
    replaceUrlTwin(run);
  }, [twin, twins]);

  /** Moves the page to the newest built run, with the query of its answer. */
  function loadLatest(run: string) {
    setTwin(run);
    if (result && view === "Trace") {
      window.history.pushState(null, "", `?twin=${encodeURIComponent(run)}&q=${encodeURIComponent(result.qid)}`);
      void load(run, result.qid, performance.now());
    } else if (view === "Trace") {
      window.history.pushState(null, "", `?twin=${encodeURIComponent(run)}`);
    } else {
      navigate(withTwin(search, run));
    }
  }

  useEffect(() => {
    const { twin: t, q } = readUrl();
    if (canQuery && t && q) void load(t, q);
    const onPop = () => {
      setSearch(window.location.search);
      const u = readUrl();
      if (u.twin) setTwin(u.twin);
      if (canQuery && u.twin && u.q) void load(u.twin, u.q);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, [canQuery]);

  async function run() {
    if (!canQuery) return;
    const targetTwin = evalTwin || twin;
    if (!targetTwin) return;
    setBusy(true);
    setProblem(null);
    const since = performance.now();
    try {
      const made = await createQuery(targetTwin, requestBody(fields));
      // The answer of a query on the store pins the page to its run.
      if (made.twin !== targetTwin && !whatIfSession) setTwin(made.twin);
      refreshTwins();
      const search = `?twin=${encodeURIComponent(made.twin)}&q=${encodeURIComponent(made.qid)}`;
      window.history.pushState(null, "", search);
      await load(made.twin, made.qid, since);
    } catch (e) {
      setResult(null);
      setProblem(e instanceof ApiProblem ? `query refused: ${e.detail}` : String(e));
      setBusy(false);
    }
  }

  function copy(text: string, what: string) {
    navigator.clipboard
      .writeText(text)
      .then(() => toast(`${what} copied`))
      .catch(() => toast(`${what} not copied`));
  }

  const sourceTwin = result ? result.twin : null;
  const sourceLines = useMemo(
    () =>
      canSources && sourceTwin && result
        ? (span: Span) =>
            getSourceLines(sourceTwin, span).catch((e: unknown) => {
              if (replaced(e)) void rerun(sourceTwin, result.qid);
              throw e;
            })
        : undefined,
    [canSources, sourceTwin, result?.qid],
  );
  const onTwin = (t: string) => {
    setTwin(t);
    setResult(null);
    if (view === "Trace") window.history.pushState(null, "", `?twin=${encodeURIComponent(t)}`);
    else navigate(withTwin(search, t));
  };

  const timing = result && !busy ? timingText(result.ms, result.timing) : null;

  const errText = (e: unknown) => (e instanceof ApiProblem ? e.detail : String(e));

  /**
   * Adds a layer to the active session when the user can change it, else to
   * a new draft: a copy of the active scenario, or a draft on the selected
   * snapshot with no active scenario.
   */
  const onWhatIfEdit = canWhatIfRead
    ? async (title: string | null, edits: EditIn[]) => {
        try {
          const out = await addLayerOrDraft(sessionRef.current, canWhatIfWrite, isSnapshot(usable) ? usable : null, { title, enabled: true, edits });
          applySession(sessionOf(out.scenario));
          toast(out.created ? `draft ${out.scenario.scenario} created` : `layer ${out.scenario.layers.length} added to ${out.scenario.scenario}`);
        } catch (e: unknown) {
          toast(errText(e));
        }
      }
    : undefined;

  const openScenario = (kind: "draft" | "named", name: string) => {
    (kind === "draft" ? getDraft(name) : getScenario(name))
      .then((sc) => applySession(sessionOf(sc)))
      .catch((e: unknown) => toast(errText(e)));
  };

  const activeTwin = evalTwin || twin;
  const traceBaseTwin = whatIfSession && whatIfMode === "scenario" ? whatIfSession.scenario.base : null;

  let content;
  if (view === null) {
    content = (
      <div class="page">
        <Card>
          <Empty>No UI view is permitted for this account.</Empty>
        </Card>
      </div>
    );
  } else if (view === "Tokens" && user && canManageTokens) {
    content = (
      <div class="page fill">
        <TokensView user={user} />
      </div>
    );
  } else if (view === "Settings" && user && canAdmin) {
    content = (
      <div class="page fill">
        <AdminView user={user} />
      </div>
    );
  } else if (view === "Inventory") {
    content = (
      <div class="page fill">
        <InventoryView
          twin={usable}
          row={prefs.row}
          canWrite={canInvWrite}
          canCollect={canInvCollect}
          canReadDevices={canDevices}
          canReadNeighbours={canNeighbours}
        />
      </div>
    );
  } else if (stateText) {
    content = null;
  } else if (view === "What-If") {
    content = (
      <div class="page fill">
        <WhatIfView
          twin={usable}
          held={twins.find((t) => t.id === "store")?.held ?? null}
          initialScenario={scenarioOf(search)}
          session={whatIfSession}
          onSession={applySession}
          suites={whatIfSuites}
          onSuites={setWhatIfSuites}
          canWrite={canWhatIfWrite}
          canExport={canExport}
          onTracePrefix={
            canQuery
              ? (prefix) => {
                  const hostIp = prefix.split("/")[0] ?? prefix;
                  setFields((f) => ({ ...f, "destination.ip": hostIp }));
                  navigate(viewSearch("Trace", activeTwin));
                }
              : undefined
          }
          onTopologyDevice={canTopology ? (device) => navigate(deviceTopologySearch(activeTwin, device)) : undefined}
          onTables={canFib ? (table, filters) => navigate(tableSearch(activeTwin, table, filters)) : undefined}
        />
      </div>
    );
  } else if (view === "Topology") {
    content = (
      <div class="page fill">
        <TopologyView
          twin={evalTwin}
          qid={queryOf(search)}
          search={search}
          navigate={navigate}
          onFunctions={canFunctions ? (device) => navigate(functionsSearch(activeTwin, device)) : undefined}
          onEntryPoint={
            canQuery
              ? (ingress) => {
                  setFields((f) => ({ ...f, ingress }));
                  navigate(viewSearch("Trace", activeTwin));
                }
              : undefined
          }
          canExport={canExport}
          canReadSources={canSources}
          canReadInventory={canInvRead}
          canReadDevices={canDevices}
          canReadGuests={canGuests}
          canReadAttachments={canAttachments}
          whatIf={whatIfOverlay}
          onWhatIfEdit={onWhatIfEdit}
          problem={evalTwin ? null : twinsProblem}
        />
      </div>
    );
  } else if (view === "Tables") {
    content = (
      <div class="page fill">
        <TablesView
          twin={activeTwin}
          row={prefs.row}
          catalog={catalog}
          search={search}
          navigate={navigate}
          canExport={canExport}
          canReadSources={canSources}
          onUseAddress={
            canQuery
              ? (k, a) => {
                  setFields((f) => ({ ...f, [k]: a }));
                  navigate(viewSearch("Trace", activeTwin));
                }
              : undefined
          }
        />
      </div>
    );
  } else if (view === "Coverage") {
    content = (
      <div class="page fill">
        <CoverageView twin={activeTwin} row={prefs.row} search={search} navigate={navigate} canOpenTables={canCoverageTable} />
      </div>
    );
  } else {
    content = (
      <TraceView
        twin={activeTwin}
        baseTwin={traceBaseTwin}
        fields={fields}
        onFields={setFields}
        result={result}
        problem={problem}
        busy={busy}
        timing={timing}
        row={prefs.row}
        onRun={() => void run()}
        onTopology={canTopology ? (qid) => navigate(topologySearch(activeTwin, qid)) : undefined}
        copy={copy}
        sourceLines={sourceLines}
        canReadInventory={canInvRead}
        canReadDevices={canDevices}
      />
    );
  }

  return (
    <div class="frame">
      <TopBar
        view={view}
        views={navViews}
        href={(v) => viewSearch(v, twin, search, result?.qid ?? null) || "/"}
        onView={(v) => navigate(viewSearch(v, twin, search, result?.qid ?? null))}
        twins={twins}
        twin={twin}
        info={info}
        latest={newerRun(twins, twin)}
        onLatest={loadLatest}
        onTwin={onTwin}
        prefs={prefs}
        onPrefs={(p) => {
          savePrefs(p);
          setPrefs(p);
        }}
        user={user}
        canManageTokens={canManageTokens}
        onTokens={() => navigate(viewSearch("Tokens", twin, search))}
        onSignOut={props.onSignOut}
        state={stateText}
        whatIfCount={whatIfCount}
      />
      {whatIfSession ? (
        <WhatIfBar
          session={whatIfSession}
          mode={whatIfMode}
          onMode={setWhatIfMode}
          onSwitch={openScenario}
          canWrite={canWhatIfWrite}
          onSave={async (name) => {
            try {
              const sc = await promoteDraft(whatIfSession.scenario.scenario, name);
              applySession(sessionOf(sc));
              toast(`scenario ${sc.scenario} saved`);
              return true;
            } catch (e: unknown) {
              toast(errText(e));
              return false;
            }
          }}
          onExport={() => void exportSessionSpec(whatIfSession).catch((e: unknown) => toast(errText(e)))}
          showOpenWhatIf={canWhatIfRead && view !== "What-If"}
          onOpenWhatIf={() =>
            navigate(
              whatIfSearch(
                twin,
                whatIfSession.kind === "named" ? whatIfSession.scenario.scenario : null,
                whatIfSession.kind === "draft" ? whatIfSession.scenario.scenario : null,
              ),
            )
          }
          onDiscard={() => {
            const name = whatIfSession.scenario.scenario;
            deleteDraft(name)
              .then(() => {
                applySession(null);
                toast(`draft ${name} discarded`);
              })
              .catch((e: unknown) => toast(errText(e)));
          }}
          onClose={() => {
            applySession(null);
            setWhatIfMode("scenario");
          }}
          onCopy={copy}
          suites={whatIfSuites}
        />
      ) : null}
      <main class="content" id="content">
        {content}
      </main>
      <ToastHost />
    </div>
  );
}
