// The Topology view: the map of one scope with the paths of the query on
// it, the chips of the query and the scope, its controls, and the panel of
// the selected card.
import { useEffect, useMemo, useState } from "preact/hooks";
import { ApiProblem, type TraceResult, getInventory, queryForMap, tableRows, topologyFileUrl } from "../api/client";
import { type Site, sitesByName } from "../inventory/model";
import { Card, Empty, PageHead, PanelLayout } from "../page/Card";
import { Icon } from "../page/Icon";
import { MenuButton } from "../page/Menu";
import { Chip } from "../page/Pill";
import { Segmented } from "../page/Segmented";
import { saveFile } from "../page/save";
import { DeviceField, SiteField } from "./DeviceField";
import { EXPORTS, exportParams, vendorsOf } from "./draw";
import { LAYERS, PROTOCOLS, type Layer, type MapGraph, type PathEndpoint, type Protocol, buildGraph, filterUnderlay, guestsOf } from "./graph";
import { type MapLayout, layoutMap } from "./layout";
import { type CentreOn, MapCanvas } from "./MapCanvas";
import { MapPanel } from "./MapPanel";
import { type MapPath, overlayOf, pathGraphInput, visiblePathMarks, pathsOf, queryText, withPeers } from "./paths";
import { type Scope, collapseScope, expandScope, resolveScope, scopeApi, scopeExtras, scopeOf, scopeSearch, sitesOf, withoutQuery } from "./scope";
import { type MapIndex, indexLayout } from "./view";
import type { EditIn, TopologyOverlay } from "../whatif/model";

export interface TopologyProps {
  /** The twin of the page, empty while it cannot answer. */
  twin: string;
  /** The query id of the page, or null. */
  qid: string | null;
  trace?: TraceResult | null;
  onTrace?: (trace: TraceResult) => void;
  down?: readonly string[];
  /** The search part of the URL of the page. */
  search: string;
  /** Opens the URL with a new search part. */
  navigate: (search: string) => void;
  /** Opens the table `functions` for a device, omitted when not permitted. */
  onFunctions?: (device: string) => void;
  /** Sets the entry point of the query, `<device>` or `<device>/<interface>`, and opens the Trace view. */
  onEntryPoint?: (ingress: string) => void;
  /** Active what-if overlay marks for downed links and edited devices. */
  whatIf?: TopologyOverlay | null;
  onWhatIfEdit?: (title: string | null, edits: EditIn[]) => Promise<void>;
  canExport?: boolean;
  canReadSources?: boolean;
  canReadInventory?: boolean;
  canReadDevices?: boolean;
  canReadGuests?: boolean;
  canReadAttachments?: boolean;
  /** The problem of the twin list while the page has no twin, or null. */
  problem?: string | null;
}

interface Drawn {
  state: "draw";
  key: string;
  graph: MapGraph;
  hosts: ReadonlySet<string>;
  layers: Layer[];
  /** The protocols and the BGP families of the layer underlay. */
  underlay: { protocols: Protocol[]; families: string[] };
  devices: string[];
  vendors: Map<string, string>;
}

type Shown = Drawn | { state: "too-many"; key: string; count: number | null } | { state: "none"; key: string } | { state: "problem"; key: string; text: string };

const PROTOCOL_NAMES: Record<Protocol, string> = { bgp: "BGP", ospf: "OSPF" };

function problemText(e: unknown): string {
  if (e instanceof ApiProblem) return e.title;
  return e instanceof Error ? e.message : String(e);
}

/** The vendors of the devices of a scope, from the table `devices`. */
async function vendorsOfDevices(twin: string, devices: readonly string[]): Promise<Map<string, string>> {
  if (devices.length === 0) return new Map();
  try {
    const t = await tableRows(twin, "devices", { device: devices.join(","), columns: "device,vendor", limit: String(devices.length) });
    return vendorsOf(t);
  } catch {
    return new Map();
  }
}

/** The guest NICs of a Proxmox VE node, from the table `guests`. */
async function guestsOfNode(twin: string, device: string): Promise<PathEndpoint[]> {
  try {
    const t = await tableRows(twin, "guests", { device, columns: "device,endpoint,port", limit: "1000" });
    return guestsOf(t.columns, t.rows);
  } catch {
    return [];
  }
}

export function TopologyView(props: TopologyProps) {
  const { twin, qid } = props;
  const canExport = props.canExport !== false;
  const canReadSources = props.canReadSources !== false;
  const canReadInventory = props.canReadInventory !== false;
  const canReadDevices = props.canReadDevices !== false;
  const canReadGuests = props.canReadGuests !== false;
  const canReadAttachments = props.canReadAttachments !== false;
  const down = props.down ?? [];
  const scope = useMemo(() => scopeOf(props.search), [props.search]);
  const scopeKey = JSON.stringify(scope);
  const [inventory, setInventory] = useState<{ name: string; site?: string | null }[] | null | undefined>(canReadInventory ? undefined : null);
  const [siteRecords, setSiteRecords] = useState<ReadonlyMap<string, Site>>(new Map());
  const [inventoryProblem, setInventoryProblem] = useState<string | null>(null);
  const [paths, setPaths] = useState<{ key: string; list: MapPath[]; text: string; overlay: Map<number, string[]>; problem: string | null } | null>(
    null,
  );
  const [shown, setShown] = useState<Shown | null>(null);
  const [layer, setLayer] = useState<Layer>("physical");
  const [protocols, setProtocols] = useState<ReadonlySet<Protocol>>(new Set(PROTOCOLS));
  const [family, setFamily] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [centre, setCentre] = useState<CentreOn | null>(null);
  const [ports, setPorts] = useState(false);
  const [speeds, setSpeeds] = useState(false);

  const rawBranch = new URLSearchParams(props.search).get("branch");
  const branch = rawBranch !== null && /^\d+$/.test(rawBranch) ? Number(rawBranch) : null;
  const pathKey = JSON.stringify([twin, qid, down, branch]);
  const drawKey = `${pathKey}\u0000${scopeKey}`;
  // The number of reads of the inventory and of the paths after a failed read.
  const [inventoryTry, setInventoryTry] = useState(0);
  const [pathsTry, setPathsTry] = useState(0);

  // A new scope or twin reads a failed inventory or failed paths of the same query again.
  useEffect(() => {
    if (inventoryProblem !== null) setInventoryTry((n) => n + 1);
    if (paths?.problem != null && paths.key === pathKey) setPathsTry((n) => n + 1);
  }, [drawKey]);

  useEffect(() => {
    if (!canReadInventory) {
      setInventory(null);
      return;
    }
    let live = true;
    setInventory(undefined);
    getInventory()
      .then((inv) => {
        if (!live) return;
        setInventory(inv.devices.map((d) => ({ name: d.name, site: d.site ?? null })));
        setSiteRecords(sitesByName(inv.sites));
        setInventoryProblem(null);
      })
      .catch((e: unknown) => {
        if (!live) return;
        setInventory(null);
        setInventoryProblem(problemText(e));
      });
    return () => {
      live = false;
    };
  }, [canReadInventory, inventoryTry]);

  useEffect(() => {
    if (!twin || !qid) {
      setPaths(null);
      return;
    }
    let live = true;
    setPaths(null);
    queryForMap(twin, qid, down, props.trace)
      .then(({ trace, drawing }) => {
        if (!live) return;
        if (trace !== props.trace) props.onTrace?.(trace);
        setPaths({ key: pathKey, list: withPeers(pathsOf(trace.out, branch), drawing), text: queryText(trace.out), overlay: overlayOf(drawing), problem: null });
      })
      .catch((e: unknown) => {
        if (live) setPaths({ key: pathKey, list: [], text: "", overlay: new Map(), problem: problemText(e) });
      });
    return () => {
      live = false;
    };
  }, [pathKey, pathsTry]);

  const pathsNow = paths && paths.key === pathKey ? paths : null;
  const pathList = pathsNow ? pathsNow.list : null;
  const readProblem = !twin
    ? (props.problem ?? null)
    : (pathsNow?.problem ?? (scope.kind === "site" && inventory === null ? inventoryProblem : null));
  const waiting = !twin || readProblem !== null || (qid !== null && pathList === null) || (scope.kind === "site" && inventory === undefined);

  useEffect(() => {
    if (waiting) return;
    let live = true;
    const api = scopeApi(twin);
    (async (): Promise<Shown> => {
      const r = await resolveScope(scope, api, inventory ?? null, pathList);
      if (r.state !== "draw") return r.state === "too-many" ? { state: "too-many", key: drawKey, count: r.count } : { state: "none", key: drawKey };
      const [extras, vendors] = await Promise.all([
        canReadAttachments ? scopeExtras(api, r.devices) : Promise.resolve({ endpoints: new Map(), neighbours: [] }),
        canReadDevices ? vendorsOfDevices(twin, r.devices) : Promise.resolve(new Map<string, string>()),
      ]);
      const guests = canReadGuests && scope.kind === "device" && vendors.get(scope.device) === "pve" ? await guestsOfNode(twin, scope.device) : [];
      const fromPaths = pathList ? pathGraphInput(pathList) : { pathEndpoints: [], pathHops: [], pathExits: [] };
      const pathEndpoints = [...fromPaths.pathEndpoints, ...guests];
      const graph = buildGraph({ topology: r.topology, ...extras, ...fromPaths, pathEndpoints });
      const hosts = new Set(r.devices.filter((d) => vendors.get(d) === "pve"));
      const choices = r.topology.underlay;
      const underlay = { protocols: PROTOCOLS.filter((p) => choices?.protocols.includes(p)), families: choices?.families ?? [] };
      const layers = LAYERS.filter((l) => r.topology.layers.includes(l) && (l !== "underlay" || underlay.protocols.length > 0));
      return { state: "draw", key: drawKey, graph, hosts, layers, underlay, devices: r.devices, vendors };
    })()
      .then((s) => {
        if (live) setShown(s);
      })
      .catch((e: unknown) => {
        if (live) setShown({ state: "problem", key: drawKey, text: problemText(e) });
      });
    return () => {
      live = false;
    };
  }, [drawKey, waiting]);

  const current: Shown | null = readProblem !== null ? { state: "problem", key: drawKey, text: readProblem } : shown && shown.key === drawKey ? shown : null;
  const drawn = current?.state === "draw" ? current : null;
  const shownLayer: Layer = drawn && !drawn.layers.includes(layer) ? (drawn.layers[0] ?? "physical") : layer;
  const placed = useMemo<{ layout: MapLayout; index: MapIndex } | null>(() => {
    if (!drawn) return null;
    const layout = layoutMap(drawn.graph, drawn.hosts, shownLayer);
    return { layout, index: indexLayout(layout) };
  }, [drawn, shownLayer]);

  useEffect(() => {
    if (selected !== null && drawn && !drawn.graph.node.has(selected)) setSelected(null);
  }, [drawn]);

  const shownFamily = family !== null && drawn?.underlay.families.includes(family) ? family : null;
  const graph = useMemo(
    () => (drawn && shownLayer === "underlay" ? filterUnderlay(drawn.graph, { protocols, family: shownFamily }) : (drawn?.graph ?? null)),
    [drawn, shownLayer, protocols, shownFamily],
  );

  const marks = useMemo(
    () => (graph ? visiblePathMarks(graph, pathList ?? [], shownLayer, pathsNow?.overlay ?? null) : null),
    [graph, pathsNow, shownLayer],
  );

  const setScope = (s: Scope) => props.navigate(scopeSearch(props.search, s));
  const sites = useMemo(() => (inventory ? sitesOf(inventory) : []), [inventory]);
  const wide: Scope = qid ? { kind: "paths", expand: [] } : { kind: "twin" };
  const onDevice = (name: string) => {
    if (name !== "") setScope({ kind: "device", device: name, expand: [] });
  };
  const deviceField = <DeviceField twin={twin} device="" onDevice={onDevice} autoFocus={current?.state === "too-many"} />;

  const single = pathList?.length === 1 ? pathList[0] : null;
  const noTunnel = single && shownLayer === "overlay" && !pathsNow?.overlay.has(single.index);
  const chips = (
    <>
      {qid && pathsNow?.text ? <Chip column={branch === null ? "All paths" : `Forward path ${branch + 1}`} value={pathsNow.text} onRemove={() => props.navigate(withoutQuery(props.search))} /> : null}
      {scope.kind === "device" ? <Chip column="device" value={scope.device} onRemove={() => setScope(wide)} /> : null}
      {scope.kind === "site" ? <Chip column="site" value={scope.site} onRemove={() => setScope(wide)} /> : null}
      {scope.kind === "device" || scope.kind === "paths"
        ? scope.expand.map((d) => <Chip column="neighbours" value={d} onRemove={() => setScope(collapseScope(scope, d))} />)
        : null}
    </>
  );

  const controls = (
    <span class="map-controls">
      {chips}
      {sites.length > 0 ? <SiteField sites={sites} records={siteRecords} site="" onSite={(v) => v && setScope({ kind: "site", site: v })} /> : null}
      {drawn && drawn.layers.length > 1 ? (
        <span class="map-field">
          <span class="t-label">Layer</span>
          <Segmented<Layer> label="Layer" value={shownLayer} options={drawn.layers} onChange={setLayer} />
        </span>
      ) : null}
      {drawn && shownLayer === "underlay" && drawn.underlay.protocols.length > 1
        ? drawn.underlay.protocols.map((p) => (
            <label class="map-check">
              <input
                type="checkbox"
                checked={protocols.has(p)}
                onChange={() => {
                  const next = new Set(protocols);
                  if (!next.delete(p)) next.add(p);
                  setProtocols(next);
                }}
              />
              {PROTOCOL_NAMES[p]}
            </label>
          ))
        : null}
      {drawn && shownLayer === "underlay" && protocols.has("bgp") && drawn.underlay.families.length > 1 ? (
        <label class="map-field">
          <span class="t-label">Family</span>
          <select class="t-value" value={shownFamily ?? ""} onChange={(e) => setFamily(e.currentTarget.value || null)}>
            <option value="">all</option>
            {drawn.underlay.families.map((f) => (
              <option value={f}>{f}</option>
            ))}
          </select>
        </label>
      ) : null}
      {current?.state !== "too-many" ? deviceField : null}
      {shownLayer === "physical" ? (
        <>
          <label class="map-check">
            <input type="checkbox" checked={ports} onChange={() => setPorts(!ports)} />
            Port names
          </label>
          <label class="map-check">
            <input type="checkbox" checked={speeds} onChange={() => setSpeeds(!speeds)} />
            Link speed
          </label>
        </>
      ) : null}
    </span>
  );

  const exportMenu =
    drawn && canExport ? (
      <MenuButton
        kind="menu"
        label="Export"
        align="end"
        button={
          <span class="with-icon map-export">
            Export
            <Icon name="menu" />
          </span>
        }
      >
        {(close) =>
          EXPORTS.map((x) => (
            <button
              type="button"
              class="menu-item"
              role="menuitem"
              tabIndex={-1}
              onClick={() => {
                saveFile(topologyFileUrl(twin, exportParams(scope, drawn.devices, x.format)), `${twin}-topology.${x.ext}`);
                close();
              }}
            >
              {x.label}
            </button>
          ))
        }
      </MenuButton>
    ) : null;

  let body;
  if (!current) body = null;
  else if (current.state === "too-many") {
    body = <div class="map-state">{deviceField}</div>;
  } else if (current.state === "none") {
    body = (
      <div class="map-state">
        <Empty>no device</Empty>
      </div>
    );
  } else if (current.state === "problem") {
    body = (
      <div class="map-state">
        <Empty problem>{current.text}</Empty>
      </div>
    );
  } else if (marks && placed && graph) {
    body = (
      <MapCanvas
        graph={graph}
        viewKey={current.key}
        layout={placed.layout}
        index={placed.index}
        layer={shownLayer}
        marks={marks}
        selected={selected}
        onSelect={setSelected}
        vendors={current.vendors}
        ports={shownLayer === "physical" && ports}
        speeds={shownLayer === "physical" && speeds}
        centre={centre}
        whatIf={props.whatIf}
      />
    );
  }

  const panel =
    graph && selected !== null ? (
      <MapPanel
        twin={twin}
        graph={graph}
        layer={shownLayer}
        id={selected}
        onClose={() => setSelected(null)}
        onShow={(id) => {
          setSelected(id);
          setCentre((c) => ({ id, n: (c?.n ?? 0) + 1 }));
        }}
        onFunctions={props.onFunctions}
        onEntryPoint={props.onEntryPoint}
        onExpand={(d) => {
          const next = expandScope(scope, d);
          return next ? () => setScope(next) : null;
        }}
        onWhatIfEdit={props.onWhatIfEdit}
        canReadSources={canReadSources}
        canReadDevices={canReadDevices}
        canReadAttachments={canReadAttachments}
      />
    ) : null;

  return (
    <>
      <PageHead tabs={controls} actions={exportMenu} />
      {single && single.devices.length ? (
        <div class="route-context t-label muted">
          <span class="t-value">{single.devices.join(" to ")}</span>
          {noTunnel ? <span>No overlay tunnel shown for this path.</span> : null}
          {single.exit ? <span>Exit via {single.exit.port ?? single.exit.device}. Delivery beyond the modelled network is unverified.</span> : null}
        </div>
      ) : null}
      <PanelLayout fill panel={panel}>
        <Card flush fill>
          {body}
        </Card>
      </PanelLayout>
    </>
  );
}
