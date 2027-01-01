// The page: the frame with the top bar, and the views. The
// page holds the query of the Trace view and its answer.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiProblem, type ServerTiming, type TraceResult, type TwinRef, deleteDraft, getCatalog, getDraft, getQuery, getScenario, getSourceLines, getTwin, listTwins, onReplaced, promoteDraft, queryProblem, runQuery } from "./api/client";
import type { Me, Span, TableDef, Twin } from "./api/types";
import { AdminView } from "./admin/AdminView";
import { TokensView } from "./auth/TokensView";
import { allowsTable, hasScope } from "./auth/model";
import { CoverageView } from "./coverage/CoverageView";
import { InventoryView } from "./inventory/InventoryView";
import { TraceView } from "./ladder/Trace";
import { Card, Empty } from "./page/Card";
import { clockText, snapshotTime, navFor, type View } from "./page/frame";
import { ToastHost } from "./page/Toast";
import { toast, toastProblem } from "./page/notes";
import { pollDelay } from "./page/poll";
import { TopBar } from "./page/TopBar";
import { deviceTopologySearch, draftOf, functionsSearch, isSnapshot, pinOf, queryOf, scenarioOf, shownTwin, tableSearch, topologySearch, twinState, twinStateText, viewOf, viewSearch, whatIfSearch, withDraft, withPin, withTwin } from "./page/url";
import { type Fields, TraceRequests, keepTrace, requestBody, traceEcho, traceFields } from "./page/query";
import { TablesView } from "./tables/TablesView";
import { TopologyView } from "./topology/TopologyView";
import { type Prefs, applyTheme, loadPrefs, savePrefs } from "./theme";
import { WhatIfBar } from "./whatif/WhatIfBar";
import { WhatIfView } from "./whatif/WhatIfView";
import { type EditIn, type WhatIfMode, type WhatIfSession, activeTwinId, draftOfTwin, enabledLayerCount, parseEditsOverlay, scenarioSelection, sessionForStore, sessionOf } from "./whatif/model";
import { addLayerNoted, exportSessionSpec, storeDraft, storedDraft } from "./whatif/ops";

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
  const access = JSON.stringify([user?.name, user?.auth_source, user?.scopes, user?.tables]);
  const navViews = useMemo(() => navFor(user), [user]);
  const canManageTokens = user !== null && hasScope(user, "rsim.tokens.own");
  const canAdmin = user !== null && hasScope(user, "rsim.admin");
  const canQuery = hasScope(user, "rsim.twin.query");
  const canTopology = hasScope(user, "rsim.twin.topology");
  const canTables = hasScope(user, "rsim.twin.tables");
  const canSources = hasScope(user, "rsim.twin.sources");
  const canConfig = hasScope(user, "rsim.twin.config");
  const canExport = hasScope(user, "rsim.twin.export");
  const canWhatIfRead = hasScope(user, "rsim.whatif.read");
  const canWhatIfWrite = hasScope(user, "rsim.whatif.write");
  const canInvRead = hasScope(user, "rsim.inventory.read");
  const canInvWrite = hasScope(user, "rsim.inventory.write");
  const canInvCollect = hasScope(user, "rsim.inventory.collect");
  const canInvPins = hasScope(user, "rsim.inventory.pins");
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
  // The pinned twin of the URL, or null in Live mode.
  const [pin, setPin] = useState<string | null>(() => pinOf(window.location.search));
  const pinRef = useRef(pin);
  pinRef.current = pin;
  const twinsRef = useRef(twins);
  twinsRef.current = twins;
  // The time in ms of the last local "Collect now", and the number of them.
  const collectAt = useRef<number | null>(null);
  const [collects, setCollects] = useState(0);
  const [info, setInfo] = useState<Twin | null>(null);
  const [fields, setFields] = useState<Fields>({});
  const [result, setResult] = useState<TraceResult | null>(null);
  const resultRef = useRef(result);
  resultRef.current = result;
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const requests = useMemo(() => new TraceRequests(), []);
  const rerunning = useRef(false);
  // The view of the URL: Trace with no view parameter, else the view of the parameter `view`.
  const [search, setSearch] = useState(window.location.search);
  const [catalog, setCatalog] = useState<TableDef[] | null>(null);
  const [openedSession, setWhatIfSession] = useState<WhatIfSession | null>(null);
  const [requestedMode, setWhatIfMode] = useState<WhatIfMode>("scenario");
  const [whatIfSuites, setWhatIfSuites] = useState<string[] | "all">([]);
  // Whether the read of the draft of the URL or of the session storage is done.
  const [draftRestored, setDraftRestored] = useState(false);
  const [replacedScenario, setReplacedScenario] = useState<string | null>(null);
  const store = twins.find((t) => t.id === "store");
  const whatIfSession = useMemo(() => sessionForStore(openedSession, store, replacedScenario), [openedSession, store, replacedScenario]);
  const { stale, basePin, mode: whatIfMode } = scenarioSelection(whatIfSession, pin, requestedMode);
  const expiredLink = stale && (basePin !== pin || pinOf(search) === whatIfSession?.scenario.twin.id);
  const twin = shownTwin(twins, basePin);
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
  const scenarioTwin = whatIfSession && whatIfMode === "scenario" ? whatIfSession.scenario.twin.id : null;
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
  function applySession(s: WhatIfSession | null, from?: WhatIfSession | null) {
    const prev = sessionRef.current;
    // A delayed add must not replace a newer edit or another session. A label refresh keeps the layers.
    if (from !== undefined && from?.scenario.layers !== prev?.scenario.layers) return;
    if (s?.scenario.twin.id !== prev?.scenario.twin.id || (s && requestedMode !== "scenario")) invalidateQuery();
    if (s && (s.kind !== prev?.kind || s.scenario.scenario !== prev?.scenario.scenario)) {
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
    const current = requests.selection();
    getDraft(name)
      .then((sc) => {
        if (current() && !sessionRef.current) applySession(sessionOf(sc));
      })
      .catch(() => { if (current()) storeDraft(null); })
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

  function invalidateQuery() {
    requests.cancel();
    setBusy(false);
  }

  function showTrace(trace: TraceResult, refresh = false) {
    setProblem(null);
    setResult(trace);
    if (!refresh) setFields(traceEcho(trace.out.query as unknown as Record<string, unknown>));
  }

  function comparisonBase(t: string, down: readonly string[] = []) {
    if (t === "store") return null;
    if (down.length) return t;
    const scenario = sessionRef.current?.scenario;
    return scenario?.twin.id === t ? scenario.base : null;
  }

  async function load(t: string, qid: string, since: number = performance.now(), down: readonly string[] = [], refresh = false) {
    if (!canQuery) return;
    const current = requests.start(t);
    const liveRead = !pinRef.current && !down.length && !sessionRef.current;
    setBusy(true);
    setProblem(null);
    try {
      const { out, timing, comparison } = await getQuery(t, qid, down, canTopology, comparisonBase(t, down));
      if (!current()) return;
      // A twin with `down` is addressed by its base snapshot plus `down`.
      const resultTwin = down.length > 0 ? out.twin.base : out.twin.id;
      showTrace({ twin: resultTwin, qid, out, comparison, ms: performance.now() - since, timing, down: [...down] }, refresh);
      // An answer of another snapshot than the requested twin reads the twin list again.
      if (resultTwin !== t) void refreshTwins();
    } catch (e) {
      if (!current()) return;
      if (refresh) {
        toastProblem(e instanceof ApiProblem ? e.detail : String(e));
        return;
      }
      if (liveRead && replaced(e) && isSnapshot(t)) {
        await rerun(t, qid, since, down);
        return;
      }
      setResult(null);
      setProblem(queryProblem(e, qid));
    } finally {
      if (current()) setBusy(false);
    }
  }

  /** Reads the twin list again. A failed read keeps the list. */
  function refreshTwins(): Promise<void> {
    return listTwins()
      .then(setTwins)
      .catch(() => undefined);
  }

  /**
   * The twin of a request for the twin `t` of a URL: in Live mode, with
   * null, the held snapshot of the store, and the alias `store` before the
   * first list.
   */
  function requestTwin(t: string | null): string {
    return shownTwin(twinsRef.current, t === "store" ? null : t) || "store";
  }

  /** Runs the query again on the newest snapshot after its snapshot is replaced. */
  async function rerun(old: string, qid: string, since: number = performance.now(), down: readonly string[] = []) {
    if (rerunning.current) return;
    rerunning.current = true;
    toast(`${old} replaced`);
    void refreshTwins();
    try {
      await load("store", qid, since, down);
    } finally {
      rerunning.current = false;
    }
  }

  useEffect(() => {
    // The page of a pinned snapshot that the server replaced goes to Live mode.
    onReplaced((requested) => {
      void refreshTwins();
      if (requested === sessionRef.current?.scenario.twin.id) setReplacedScenario(requested);
      if (pinRef.current !== requested) return;
      toastProblem(`${requested} expired. The view is live.`);
      setPin(null);
      const next = requested.includes("~") ? withTwin(window.location.search, null) : withPin(window.location.search, null);
      window.history.replaceState(null, "", next || "/");
      setSearch(next);
    });
    return () => onReplaced(null);
  }, []);

  // A poll can evict a scenario before any request for it returns 410.
  useEffect(() => {
    if (!stale || !whatIfSession) return;
    if (result?.twin === whatIfSession.scenario.twin.id) setResult(null);
    if (!expiredLink) return;
    const next = withTwin(window.location.search, basePin);
    setPin(basePin);
    window.history.replaceState(null, "", next || "/");
    setSearch(next);
  }, [stale, expiredLink, basePin, result?.twin, whatIfSession]);

  // The read of the twin list after each wait of `pollDelay`, and at once
  // when the page becomes visible. A hidden page reads no list.
  const building = twins.some((t) => t.id === "store" && t.loading != null);
  useEffect(() => {
    if (!listed) return;
    let live = true;
    let reading = false;
    let timer: number | undefined;
    const arm = () => {
      window.clearTimeout(timer);
      const wait = pollDelay({ hidden: document.hidden, loading: building, now: Date.now(), collectAt: collectAt.current });
      if (wait !== null) timer = window.setTimeout(read, wait);
    };
    const read = () => {
      if (reading) return;
      reading = true;
      void refreshTwins().finally(() => {
        reading = false;
        if (live) arm();
      });
    };
    const onVisible = () => {
      window.clearTimeout(timer);
      if (!document.hidden) read();
    };
    arm();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      live = false;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [listed, building, collects]);

  useEffect(() => {
    const { twin: t, q } = readUrl();
    // Topology resolves its own links once the exact twin is ready.
    const mapLink = () => canTopology && viewOf(window.location.search) === "Topology";
    if (canQuery && q && !mapLink()) void load(requestTwin(t), q);
    const onPop = () => {
      invalidateQuery();
      setSearch(window.location.search);
      const u = readUrl();
      setPin(pinOf(window.location.search));
      const cached = resultRef.current;
      if (canQuery && u.q && !mapLink() && !(cached?.qid === u.q && (cached.twin === u.twin || (!u.twin && isSnapshot(cached.twin))))) {
        void load(requestTwin(u.twin), u.q);
      }
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, [canQuery, canTopology]);

  async function run(submitted?: Fields) {
    if (!canQuery) return;
    const targetTwin = evalTwin || twin;
    if (!targetTwin) return;
    const activeFields = submitted ?? fields;
    const current = requests.start(targetTwin);
    setBusy(true);
    setProblem(null);
    const since = performance.now();
    try {
      const made = await runQuery(targetTwin, requestBody(traceFields(activeFields)), canTopology, [], comparisonBase(targetTwin));
      if (!current()) return;
      if (targetTwin !== made.out.twin.id) void refreshTwins();
      // The URL holds the twin of the answer for a scenario and for a pinned twin, and no twin in Live mode.
      const urlTwin = scenarioTwin !== null || made.twin === pinRef.current ? made.twin : "";
      const next = viewSearch("Trace", urlTwin, "", made.qid);
      window.history.pushState(null, "", next);
      setSearch(next);
      showTrace({ ...made, twin: made.out.twin.id, ms: performance.now() - since, down: [] });
    } catch (e) {
      if (!current()) return;
      setResult(null);
      setProblem(queryProblem(e));
    } finally {
      if (current()) setBusy(false);
    }
  }

  function copy(text: string, what: string) {
    navigator.clipboard
      .writeText(text)
      .then(() => toast(`${what} copied`))
      .catch(() => toastProblem(`${what} not copied`));
  }

  const sourceTwin = result ? result.twin : null;
  const sourceLines = useMemo(
    () =>
      canSources && sourceTwin && result
        ? (span: Span, signal?: AbortSignal) =>
            getSourceLines(sourceTwin, span, signal).catch((e: unknown) => {
              if (replaced(e) && isSnapshot(sourceTwin)) toastProblem("Source snapshot expired. Run the trace on the latest snapshot to inspect its sources.");
              throw e;
            })
        : undefined,
    [canSources, sourceTwin, result?.qid],
  );
  /**
   * Pins the page to a twin, or with null or the alias `store` sets Live
   * mode. A change of the mode on the same twin keeps the answer and the
   * other parameters of the URL.
   */
  const onTwin = (id: string | null) => {
    const next = id === "store" ? null : id;
    if (next === pin) return;
    invalidateQuery();
    setPin(next);
    if (shownTwin(twins, next) === twin) {
      navigate(withPin(window.location.search, next));
      return;
    }
    setResult(null);
    navigate(view === "Trace" ? viewSearch("Trace", next ?? "") : withTwin(window.location.search, next));
  };

  const timing = result && !busy ? timingText(result.ms, result.timing) : null;

  const errText = (e: unknown) => (e instanceof ApiProblem ? e.detail : String(e));

  /**
   * Adds a layer to the active session when the user can change it, else to
   * a new draft: a copy of the active scenario, or a draft on the selected
   * snapshot with no active scenario. A refused write rejects with its
   * problem.
   */
  const onWhatIfEdit = canWhatIfRead && !stale
    ? (title: string | null, edits: EditIn[]) => {
        const session = sessionRef.current;
        return addLayerNoted(session, canWhatIfWrite, isSnapshot(usable) ? usable : null, { title, enabled: true, edits }, (next) => applySession(next, session));
      }
    : undefined;

  const openScenario = (kind: "draft" | "named", name: string) => {
    invalidateQuery();
    const current = requests.selection();
    (kind === "draft" ? getDraft(name) : getScenario(name))
      .then((sc) => { if (current()) applySession(sessionOf(sc)); })
      .catch((e: unknown) => { if (current()) toastProblem(errText(e)); });
  };

  const activeTwin = evalTwin || twin;
  // A live refresh advances the query target without changing the open investigation.
  const liveTrace = pin === null && !scenarioTwin && isSnapshot(activeTwin);
  const traceTime = result && liveTrace && result.twin < activeTwin ? snapshotTime(result.twin) : null;
  const expiredTrace = traceTime !== null && store?.previous !== result?.twin;
  useEffect(() => {
    if (requests.switchTo(activeTwin || "store", liveTrace)) setBusy(false);
    setResult((last) => last && keepTrace(last.twin, activeTwin, liveTrace) ? last : null);
  }, [activeTwin, liveTrace]);
  // The twin of the URL of a link: the scenario twin, else the pinned twin, else none in Live mode.
  const linkTwin = scenarioTwin ?? basePin ?? "";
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
          canReplacePin={canInvPins}
          canReadDevices={canDevices}
          canReadNeighbours={canNeighbours}
          onCollect={() => {
            collectAt.current = Date.now();
            setCollects((n) => n + 1);
          }}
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
                  navigate(viewSearch("Trace", linkTwin));
                }
              : undefined
          }
          onTopologyDevice={canTopology ? (device) => navigate(deviceTopologySearch(linkTwin, device)) : undefined}
          onTables={canFib ? (table, filters) => navigate(tableSearch(linkTwin, table, filters)) : undefined}
        />
      </div>
    );
  } else if (view === "Topology") {
    content = (
      <div class="page fill">
        <TopologyView
          key={access}
          twin={evalTwin}
          qid={expiredLink ? null : queryOf(search)}
          trace={canQuery && !expiredTrace ? result : null}
          onTrace={showTrace}
          against={traceBaseTwin}
          search={search}
          navigate={navigate}
          onFunctions={canFunctions ? (device) => navigate(functionsSearch(linkTwin, device)) : undefined}
          onEntryPoint={
            canQuery
              ? (ingress) => {
                  setFields((f) => ({ ...f, ingress }));
                  navigate(viewSearch("Trace", linkTwin));
                }
              : undefined
          }
          canExport={canExport}
          canReadSources={canSources || canConfig}
          canReadInventory={canInvRead}
          canReadDevices={canDevices}
          canReadGuests={canGuests}
          canReadAttachments={canAttachments}
          canReadNeighbours={canNeighbours}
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
          urlTwin={linkTwin}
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
                  navigate(viewSearch("Trace", linkTwin));
                }
              : undefined
          }
        />
      </div>
    );
  } else if (view === "Coverage") {
    content = (
      <div class="page fill">
        <CoverageView twin={activeTwin} urlTwin={linkTwin} row={prefs.row} search={search} navigate={navigate} canOpenTables={canCoverageTable} />
      </div>
    );
  } else {
    content = (
      <TraceView
        key={access}
        twin={activeTwin}
        baseTwin={traceBaseTwin}
        fields={fields}
        onFields={setFields}
        result={result}
        problem={problem}
        busy={busy}
        timing={timing}
        row={prefs.row}
        onRun={(f) => void run(f)}
        expiredTrace={expiredTrace}
        previousTime={traceTime === null ? null : clockText(traceTime)}
        onLatest={() => {
          if (result) void load(activeTwin, result.qid, performance.now(), result.down, true);
        }}
        onTopology={canTopology && result && !expiredTrace ? (qid, branch) => {
          invalidateQuery();
          if (isSnapshot(result.twin)) setPin(result.twin);
          navigate(topologySearch(result.twin, qid, branch));
        } : undefined}
        copy={copy}
        sourceLines={sourceLines}
        canReadInventory={canInvRead}
        canReadDevices={canDevices}
      />
    );
  }

  return (
    <div class="frame">
      <a class="skip-link" href="#content">
        Skip to content
      </a>
      <TopBar
        view={view}
        views={navViews}
        href={(v) => viewSearch(v, pin ?? "", search, result?.qid ?? null) || "/"}
        onView={(v) => navigate(viewSearch(v, pin ?? "", search, result?.qid ?? null))}
        twins={twins}
        twin={twin}
        pin={pin}
        info={info}
        onTwin={onTwin}
        prefs={prefs}
        onPrefs={(p) => {
          savePrefs(p);
          setPrefs(p);
        }}
        user={user}
        canManageTokens={canManageTokens}
        onTokens={() => navigate(viewSearch("Tokens", pin ?? "", search))}
        onSignOut={props.onSignOut}
        state={stateText}
        whatIfCount={whatIfCount}
      />
      {whatIfSession ? (
        <WhatIfBar
          session={whatIfSession}
          mode={whatIfMode}
          onMode={(mode) => {
            if (mode !== whatIfMode) invalidateQuery();
            setWhatIfMode(mode);
          }}
          onSwitch={openScenario}
          canWrite={canWhatIfWrite}
          onSave={async (name) => {
            try {
              const sc = await promoteDraft(whatIfSession.scenario.scenario, name);
              applySession(sessionOf(sc));
              toast(`scenario ${sc.scenario} saved`);
              return true;
            } catch (e: unknown) {
              toastProblem(errText(e));
              return false;
            }
          }}
          onExport={() => void exportSessionSpec(whatIfSession).catch((e: unknown) => toastProblem(errText(e)))}
          showOpenWhatIf={canWhatIfRead && view !== "What-If"}
          onOpenWhatIf={() =>
            navigate(
              whatIfSearch(
                pin ?? "",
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
              .catch((e: unknown) => toastProblem(errText(e)));
          }}
          onClose={() => {
            applySession(null);
            setWhatIfMode("scenario");
          }}
          onCopy={copy}
          suites={whatIfSuites}
        />
      ) : null}
      <main class="content" id="content" tabIndex={-1}>
        {content}
      </main>
      <ToastHost />
    </div>
  );
}
