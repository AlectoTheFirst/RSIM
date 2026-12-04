// The page: the frame with the top bar, and the views. The
// page holds the query of the Trace view and its answer.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiProblem, type ServerTiming, type TwinRef, addScenarioLayer, createQuery, getCatalog, getQuery, getSourceLines, getTwin, listTwins, onReplaced } from "./api/client";
import type { Me, PathAnswer, SetAnswer, Span, TableDef, Twin } from "./api/types";
import { TokensView } from "./auth/TokensView";
import { CoverageView } from "./coverage/CoverageView";
import { InventoryView } from "./inventory/InventoryView";
import { TraceView } from "./ladder/Trace";
import type { View } from "./page/frame";
import { ToastHost } from "./page/Toast";
import { toast } from "./page/notes";
import { TopBar } from "./page/TopBar";
import { deviceTopologySearch, functionsSearch, isSnapshot, newerRun, pinnedRun, queryOf, scenarioOf, tableSearch, topologySearch, twinState, twinStateText, viewOf, viewSearch, whatIfSearch, withTwin } from "./page/url";
import { type Fields, fieldsOf, requestBody } from "./page/query";
import { TablesView } from "./tables/TablesView";
import { TopologyView } from "./topology/TopologyView";
import { type Prefs, applyTheme, loadPrefs, savePrefs } from "./theme";
import { WhatIfBar } from "./whatif/WhatIfBar";
import { WhatIfView } from "./whatif/WhatIfView";
import { type EditIn, type WhatIfMode, type WhatIfSession, activeDownTargets, activeTwinId, enabledLayerCount, parseEditsOverlay } from "./whatif/model";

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
 * with no sign-in, which has no view Tokens.
 */
export function App(props: { user?: Me | null; onSignOut?: () => void } = {}) {
  const user = props.user ?? null;
  const [prefs, setPrefs] = useState<Prefs>(loadPrefs);
  const [twins, setTwins] = useState<TwinRef[]>([]);
  // Whether the first list of the twins came.
  const [listed, setListed] = useState(false);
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
  const urlView = viewOf(search);
  const view: View = urlView === "Tokens" && !user ? "Trace" : urlView;
  // The twin when it can answer, else empty, and the text of a twin that cannot.
  const state = twinState(listed ? twins : null, twin);
  const usable = state === "ready" ? twin : "";
  const evalTwin = activeTwinId(usable, whatIfSession, whatIfMode);
  const downTargets = useMemo(() => activeDownTargets(whatIfSession, whatIfMode), [whatIfSession, whatIfMode]);
  const whatIfCount = enabledLayerCount(whatIfSession);
  const whatIfOverlay = useMemo(
    () => (whatIfSession && whatIfMode === "scenario" ? parseEditsOverlay(whatIfSession) : null),
    [whatIfSession, whatIfMode],
  );
  const stateText = twinStateText(state);

  useEffect(() => {
    if (view === "Trace" || view === "Tokens" || view === "Topology" || view === "What-If" || catalog) return;
    getCatalog()
      .then((c) => setCatalog(c.tables))
      .catch((e: unknown) => setProblem(String(e instanceof Error ? e.message : e)));
  }, [view]);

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

  useEffect(() => {
    listTwins()
      .then((list) => {
        setTwins(list);
        setListed(true);
        setTwin((t) => t || list[0]?.id || "");
      })
      .catch((e: unknown) => setProblem(String(e instanceof Error ? e.message : e)));
  }, []);

  useEffect(() => {
    if (!usable) return;
    getTwin(usable)
      .then((t) => setInfo(t.twin))
      .catch(() => setInfo(null));
  }, [usable]);

  async function load(t: string, qid: string, since: number = performance.now(), down: readonly string[] = []) {
    setBusy(true);
    setProblem(null);
    try {
      const { out, timing } = await getQuery(t, qid, down);
      // An unnamed link-down twin is addressed by its base snapshot plus `down`.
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
      void load(run, result.qid, performance.now(), downTargets);
    } else if (view === "Trace") {
      window.history.pushState(null, "", `?twin=${encodeURIComponent(run)}`);
    } else {
      navigate(withTwin(search, run));
    }
  }

  useEffect(() => {
    const { twin: t, q } = readUrl();
    if (t && q) void load(t, q);
    const onPop = () => {
      setSearch(window.location.search);
      const u = readUrl();
      if (u.twin) setTwin(u.twin);
      if (u.twin && u.q) void load(u.twin, u.q);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  async function run() {
    const targetTwin = evalTwin || twin;
    if (!targetTwin) return;
    setBusy(true);
    setProblem(null);
    const since = performance.now();
    try {
      const made = await createQuery(targetTwin, requestBody(fields), downTargets);
      // The answer of a query on the store pins the page to its run.
      if (made.twin !== targetTwin && !whatIfSession) setTwin(made.twin);
      refreshTwins();
      const search = `?twin=${encodeURIComponent(made.twin)}&q=${encodeURIComponent(made.qid)}`;
      window.history.pushState(null, "", search);
      await load(made.twin, made.qid, since, downTargets);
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
      sourceTwin && result
        ? (span: Span) =>
            getSourceLines(sourceTwin, span).catch((e: unknown) => {
              if (replaced(e)) void rerun(sourceTwin, result.qid);
              throw e;
            })
        : undefined,
    [sourceTwin, result?.qid],
  );
  const onTwin = (t: string) => {
    setTwin(t);
    setResult(null);
    if (view === "Trace") window.history.pushState(null, "", `?twin=${encodeURIComponent(t)}`);
    else navigate(withTwin(search, t));
  };

  const timing = result && !busy ? timingText(result.ms, result.timing) : null;

  const onWhatIfNamedEdit =
    whatIfSession?.kind === "named"
      ? async (title: string | null, edits: EditIn[]) => {
          try {
            const sc = await addScenarioLayer(whatIfSession.scenario.scenario, { title, enabled: true, edits });
            setWhatIfSession({ kind: "named", scenario: sc });
            setWhatIfMode("scenario");
            toast(`layer ${sc.layers.length} added to ${sc.scenario}`);
          } catch (e: unknown) {
            toast(e instanceof ApiProblem ? e.detail : String(e));
          }
        }
      : undefined;

  const onWhatIfDown = (target: string) => {
    setWhatIfSession((prev) => {
      if (prev?.kind === "unnamed") {
        const nextId = prev.downs.reduce((m, d) => Math.max(m, d.id), 0) + 1;
        return { ...prev, downs: [...prev.downs, { id: nextId, target, enabled: true }] };
      }
      return { kind: "unnamed", base: usable || twin, downs: [{ id: 1, target, enabled: true }] };
    });
    setWhatIfMode("scenario");
    toast(`link-down ${target} staged`);
  };

  const activeTwin = evalTwin || twin;
  const traceBaseTwin =
    whatIfSession && whatIfMode === "scenario"
      ? whatIfSession.kind === "named"
        ? whatIfSession.scenario.base
        : whatIfSession.base || usable || null
      : null;

  let content;
  if (view === "Tokens" && user) {
    content = (
      <div class="page fill">
        <TokensView user={user} />
      </div>
    );
  } else if (view === "Inventory") {
    content = (
      <div class="page fill">
        <InventoryView twin={usable} row={prefs.row} />
      </div>
    );
  } else if (stateText) {
    content = null;
  } else if (view === "What-If") {
    content = (
      <div class="page fill">
        <WhatIfView
          twin={usable}
          latest={newerRun(twins, twin)}
          initialScenario={scenarioOf(search)}
          session={whatIfSession}
          onSession={(s) => {
            setWhatIfSession(s);
            if (s) setWhatIfMode("scenario");
          }}
          suites={whatIfSuites}
          onSuites={setWhatIfSuites}
          onTracePrefix={(prefix) => {
            const hostIp = prefix.split("/")[0] ?? prefix;
            setFields((f) => ({ ...f, "destination.ip": hostIp }));
            navigate(viewSearch("Trace", activeTwin));
          }}
          onTopologyDevice={(device) => navigate(deviceTopologySearch(activeTwin, device))}
          onTables={(table, filters) => navigate(tableSearch(activeTwin, table, filters))}
        />
      </div>
    );
  } else if (view === "Topology") {
    content = (
      <div class="page fill">
        <TopologyView
          twin={evalTwin}
          qid={queryOf(search)}
          down={downTargets}
          search={search}
          navigate={navigate}
          onFunctions={(device) => navigate(functionsSearch(activeTwin, device))}
          onEntryPoint={(ingress) => {
            setFields((f) => ({ ...f, ingress }));
            navigate(viewSearch("Trace", activeTwin));
          }}
          whatIf={whatIfOverlay}
          whatIfNamed={whatIfSession?.kind === "named"}
          onWhatIfNamed={onWhatIfNamedEdit}
          onWhatIfDown={onWhatIfDown}
        />
      </div>
    );
  } else if (view === "Tables") {
    content = (
      <div class="page fill">
        <TablesView
          twin={activeTwin}
          down={downTargets}
          row={prefs.row}
          catalog={catalog}
          search={search}
          navigate={navigate}
          onUseAddress={(k, a) => {
            setFields((f) => ({ ...f, [k]: a }));
            navigate(viewSearch("Trace", activeTwin));
          }}
        />
      </div>
    );
  } else if (view === "Coverage") {
    content = (
      <div class="page fill">
        <CoverageView twin={activeTwin} row={prefs.row} search={search} navigate={navigate} />
      </div>
    );
  } else {
    content = (
      <TraceView
        twin={activeTwin}
        baseTwin={traceBaseTwin}
        down={downTargets}
        fields={fields}
        onFields={setFields}
        result={result}
        problem={problem}
        busy={busy}
        timing={timing}
        row={prefs.row}
        onRun={() => void run()}
        onTopology={(qid) => navigate(topologySearch(activeTwin, qid))}
        copy={copy}
        sourceLines={sourceLines}
      />
    );
  }

  return (
    <div class="frame">
      <TopBar
        view={view}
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
          showOpenWhatIf={view !== "What-If"}
          onOpenWhatIf={() =>
            navigate(whatIfSearch(twin, whatIfSession.kind === "named" ? whatIfSession.scenario.scenario : null))
          }
          onClose={() => {
            setWhatIfSession(null);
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
