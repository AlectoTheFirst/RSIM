// The Topology view: the map of one scope with the paths of the query on
// it, the chips of the query and the scope, its controls, and the panel of
// the selected card.
import { useEffect, useMemo, useState } from "preact/hooks";
import { ApiProblem, type TraceResult, queryForMap, allRows, rowPages, topologyFileUrl } from "../api/client";
import { Card, Empty, PageHead, PanelLayout } from "../page/Card";
import { Icon } from "../page/Icon";
import { MenuButton } from "../page/Menu";
import { Chip } from "../page/Pill";
import { Segmented } from "../page/Segmented";
import { saveFile } from "../page/save";
import { DeviceField, SiteField } from "./DeviceField";
import { EXPORTS, exportParams, vendorsOf } from "./draw";
import { LAYERS, PROTOCOLS, type Layer, type PathEndpoint, type OutsideNeighbour, type Protocol, type TopologyOut, buildGraph, filterUnderlay, guestsOf } from "./graph";
import { type MapLayout, adaptiveRowMax, layoutMap } from "./layout";
import { type CentreOn, MapCanvas } from "./MapCanvas";
import { MapPanel } from "./MapPanel";
import { type MapPath, overlayOf, pathGraphInput, visiblePathMarks, pathListing, pathsOf, queryText, withPeers } from "./paths";
import { type Scope, collapseScope, enrichment, expandScope, mapSites, outsideScope, resolveScope, routingLayers, scopeApi, scopeOf, scopeSearch, withoutQuery } from "./scope";
import { type MapIndex, indexLayout } from "./view";
import type { EditIn, TopologyOverlay } from "../whatif/model";

export interface TopologyProps {
  /** The twin of the page, empty while it cannot answer. */
  twin: string;
  /** The query id of the page, or null. */
  qid: string | null;
  trace?: TraceResult | null;
  onTrace?: (trace: TraceResult) => void;
  against?: string | null;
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
  canReadNeighbours?: boolean;
  /** The problem of the twin list while the page has no twin, or null. */
  problem?: string | null;
}

interface Drawn {
  state: "draw";
  key: string;
  topology: TopologyOut;
  outside: OutsideNeighbour[];
  guests: PathEndpoint[];
  endpoints: Map<string, number>;
  gaps: string[];
  loading: boolean;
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
  if (e instanceof ApiProblem) return e.detail;
  return e instanceof Error ? e.message : String(e);
}

export async function guestsOfNode(twin: string, device: string, signal: AbortSignal): Promise<PathEndpoint[]> {
  const guests: PathEndpoint[] = [];
  const filter = { device, columns: "device,endpoint,port", limit: "1000" };
  for await (const { page, restart } of rowPages(twin, "guests", filter, signal)) {
    if (restart) guests.length = 0;
    guests.push(...guestsOf(page.columns, page.rows));
  }
  return guests;
}

export function TopologyView(props: TopologyProps) {
  const { twin, qid } = props;
  const canExport = props.canExport !== false;
  const canReadSources = props.canReadSources !== false;
  const canReadInventory = props.canReadInventory !== false;
  const canReadDevices = props.canReadDevices !== false;
  const canReadGuests = props.canReadGuests !== false;
  const canReadAttachments = props.canReadAttachments !== false;
  const canReadNeighbours = props.canReadNeighbours !== false;
  const down = props.down ?? [];
  const scope = useMemo(() => scopeOf(props.search), [props.search]);
  const scopeKey = JSON.stringify(scope);
  const [pickerProblem, setPickerProblem] = useState<string | null>(null);
  const site = scope.kind === "site" ? scope.site : null;
  const [inventory, setInventory] = useState<(Awaited<ReturnType<typeof mapSites>> & { key: string }) | null>(null);
  const [inventoryProblem, setInventoryProblem] = useState<string | null>(null);
  const [paths, setPaths] = useState<{ key: string; list: MapPath[]; listing: ReturnType<typeof pathListing> | null; text: string; overlay: Map<number, string[]>; problem: string | null } | null>(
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
  const drawKey = JSON.stringify([pathKey, scopeKey, canReadDevices, canReadInventory, canReadGuests, canReadAttachments, canReadNeighbours]);
  // The number of reads of the inventory and of the paths after a failed read.
  const [inventoryTry, setInventoryTry] = useState(0);
  const [pathsTry, setPathsTry] = useState(0);

  // A new scope or twin reads a failed inventory or failed paths of the same query again.
  useEffect(() => {
    if (inventoryProblem !== null) setInventoryTry((n) => n + 1);
    if (paths?.problem != null && paths.key === pathKey) setPathsTry((n) => n + 1);
  }, [drawKey]);

  useEffect(() => {
    if (!canReadInventory || !canReadDevices || site === null) {
      setInventory(null);
      setInventoryProblem(!canReadInventory ? "Inventory access denied" : null);
      return;
    }
    let live = true;
    const controller = new AbortController();
    setInventory(null);
    mapSites(site, false, canReadInventory && canReadDevices, controller.signal)
      .then((inv) => {
        if (!live) return;
        setInventory(inv && { ...inv, key: drawKey });
        setInventoryProblem(null);
      })
      .catch((e: unknown) => {
        if (!live) return;
        setInventory(null);
        setInventoryProblem(problemText(e));
      });
    return () => {
      live = false;
      controller.abort();
    };
  }, [drawKey, inventoryTry]);

  useEffect(() => {
    if (!twin || !qid) {
      setPaths(null);
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    setPaths(null);
    queryForMap(twin, qid, down, props.trace, down.length ? twin : props.against, signal)
      .then(({ trace, drawing }) => {
        if (signal.aborted) return;
        if (trace !== props.trace) props.onTrace?.(trace);
        setPaths({ key: pathKey, listing: pathListing(trace.out, drawing, branch), list: withPeers(pathsOf(trace.out, branch), drawing), text: queryText(trace.out), overlay: overlayOf(drawing), problem: null });
      })
      .catch((e: unknown) => {
        if (!signal.aborted) setPaths({ key: pathKey, list: [], listing: null, text: "", overlay: new Map(), problem: problemText(e) });
      });
    return () => controller.abort();
  }, [pathKey, pathsTry]);

  const pathsNow = paths && paths.key === pathKey ? paths : null;
  const listing = pathsNow?.listing;
  const pathList = pathsNow ? pathsNow.list : null;
  const readProblem = !twin ? (props.problem ?? null)
    : scope.kind === "paths" ? pathsNow?.problem ?? null
    : scope.kind === "site" ? (!canReadDevices || !canReadInventory ? "Site access denied" : inventoryProblem)
    : null;
  const waiting = !twin || readProblem !== null || (scope.kind === "paths" && pathList === null) || (site !== null && inventory?.key !== drawKey);

  useEffect(() => {
    if (waiting) return;
    const controller = new AbortController();
    const { signal } = controller;
    const draw = async () => {
      const r = await resolveScope(scope, scopeApi(twin, signal, true), inventory?.devices ?? null, pathList, canReadDevices, inventory?.total);
      if (signal.aborted) return;
      if (r.state !== "draw") {
        setShown({ ...r, key: drawKey });
        return;
      }
      const core: Drawn = {
        state: "draw", key: drawKey, topology: r.topology, devices: r.devices,
        layers: ["physical"], underlay: { protocols: [], families: [] }, vendors: new Map(), hosts: new Set(),
        endpoints: new Map(), outside: [], guests: [], loading: true, gaps: [],
      };
      setShown(core);
      const served = r.topology.twin.id;
      const api = scopeApi(served, signal);
      const [layers, endpoints, outside, vendors] = await Promise.all([
        enrichment("Routing layers", true, () => routingLayers(r.topology, r.devices, signal), r.topology),
        enrichment("Endpoints", canReadAttachments, () => api.endpointCounts(r.devices), new Map<string, number>()),
        enrichment("Neighbours", canReadNeighbours, () => api.outside(r.devices), []),
        enrichment("Device facts", canReadDevices, async () => !r.devices.length ? new Map<string, string>() : vendorsOf(await allRows(served, "devices", {
          device: r.devices.join(","), columns: "device,vendor",
        }, signal)), new Map<string, string>()),
      ]);
      if (signal.aborted) return;
      const guests = scope.kind === "device" && vendors.value.get(scope.device) === "pve"
        ? await enrichment("Guests", canReadGuests, () => guestsOfNode(served, scope.device, signal), [])
        : { value: [], gap: null };
      if (signal.aborted) return;
      const choices = layers.value.underlay;
      const underlay = { protocols: PROTOCOLS.filter((p) => choices?.protocols.includes(p)), families: choices?.families ?? [] };
      setShown({
        ...core,
        topology: layers.value,
        layers: LAYERS.filter((l) => layers.value.layers.includes(l) && (l !== "underlay" || underlay.protocols.length > 0)),
        underlay,
        vendors: vendors.value,
        hosts: new Set(r.devices.filter((d) => vendors.value.get(d) === "pve")),
        endpoints: endpoints.value,
        outside: outside.value,
        guests: guests.value,
        loading: false,
        gaps: [layers, endpoints, outside, vendors, guests].map((x) => x.gap).filter((g): g is string => g !== null),
      });
    };
    void draw().catch((e: unknown) => {
      if (!signal.aborted) setShown({ state: "problem", key: drawKey, text: problemText(e) });
    });
    return () => controller.abort();
  }, [drawKey, waiting]);

  const current: Shown | null = readProblem !== null ? { state: "problem", key: drawKey, text: readProblem } : shown && shown.key === drawKey ? shown : null;
  const drawn = current?.state === "draw" ? current : null;
  const [outsidePage, setOutsidePage] = useState(0);
  useEffect(() => setOutsidePage(0), [drawKey]);
  const neighbours = useMemo(() => outsideScope(drawn?.outside ?? [], outsidePage), [drawn, outsidePage]);
  const { page, first, last, total } = neighbours;
  const map = useMemo(() => {
    if (!drawn) return null;
    const paths = pathList ? pathGraphInput(pathList) : { pathEndpoints: [], pathHops: [], pathExits: [] };
    return buildGraph({
      topology: drawn.topology, endpoints: drawn.endpoints, outside: neighbours.links,
      ...paths, pathEndpoints: [...paths.pathEndpoints, ...drawn.guests],
    });
  }, [drawn, pathList, neighbours]);
  const shownLayer: Layer = drawn && !drawn.layers.includes(layer) ? (drawn.layers[0] ?? "physical") : layer;
  const placed = useMemo<{ layout: MapLayout; index: MapIndex } | null>(() => {
    if (!drawn || !map) return null;
    const layout = layoutMap(map, drawn.hosts, shownLayer, adaptiveRowMax(map));
    return { layout, index: indexLayout(layout) };
  }, [drawn, map, shownLayer]);

  useEffect(() => {
    if (selected !== null && map && !map.node.has(selected)) setSelected(null);
  }, [map]);

  const shownFamily = family !== null && drawn?.underlay.families.includes(family) ? family : null;
  const graph = useMemo(
    () => (map && shownLayer === "underlay" ? filterUnderlay(map, { protocols, family: shownFamily }) : map),
    [map, shownLayer, protocols, shownFamily],
  );

  const marks = useMemo(
    () => (graph ? visiblePathMarks(graph, pathList ?? [], shownLayer, pathsNow?.overlay ?? null) : null),
    [graph, pathsNow, shownLayer],
  );

  const setScope = (s: Scope) => props.navigate(scopeSearch(props.search, s));
  const wide: Scope = qid ? { kind: "paths", expand: [] } : { kind: "twin" };
  const onDevice = (name: string) => {
    if (name !== "") setScope({ kind: "device", device: name, expand: [] });
  };
  // A known device name still works without access to picker suggestions.
  const deviceField = <DeviceField twin={canReadDevices ? twin : ""} device="" onDevice={onDevice} autoFocus={current?.state === "too-many"} />;

  const single = pathList?.length === 1 ? pathList[0] : null;
  const noTunnel = single && shownLayer === "overlay" && !pathsNow?.overlay.has(single.index);
  const chips = (
    <>
      {qid && pathsNow?.text && listing ? <Chip column={listing.label} value={pathsNow.text} onRemove={() => props.navigate(withoutQuery(props.search))} /> : null}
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
      {canReadDevices && canReadInventory ? <SiteField scope={drawKey} onProblem={setPickerProblem} onSite={(v) => v && setScope({ kind: "site", site: v })} /> : null}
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
                saveFile(topologyFileUrl(drawn.topology.twin.id, exportParams(scope, drawn.devices, x.format)), `${twin}-topology.${x.ext}`);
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
  if (!current) {
    body = (
      <div class="map-state">
        <Empty>Loading topology</Empty>
      </div>
    );
  } else if (current.state === "too-many") {
    body = <div class="map-state">{current.count ?? "Too many"} devices. Select a smaller scope. {deviceField}</div>;
  } else if (current.state === "none") {
    body = (
      <div class="map-state">
        <Empty>{listing?.omitted ?? "no device"}</Empty>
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
        hosts={current.hosts}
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
        twin={drawn!.topology.twin.id}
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
      {(listing?.notice || (listing?.omitted && current?.state !== "none")) && (
        <div class="route-context t-label muted" role="status">
          {listing.notice && <span>{listing.notice}</span>}
          {listing.omitted && current?.state !== "none" && <span>{listing.omitted}</span>}
        </div>
      )}
      {drawn && (
        <div class="route-context t-label muted" role="status">
          {drawn.loading && <span>Loading routing layers and device details</span>}
          {(inventoryProblem || pickerProblem) && <span>Inventory unavailable. {inventoryProblem || pickerProblem}</span>}
          {pathsNow?.problem && <span>Query path unavailable. {pathsNow.problem}</span>}
          {drawn.gaps.map((gap) => <span>{gap}</span>)}
          {(first > 0 || last < total) && (
            <>
              <span>{drawn.devices.length} devices. Outside neighbours {first + 1} to {last} of {total}. Showing {neighbours.links.length} of {drawn.outside.length} outside links.</span>
              <button type="button" disabled={!page} onClick={() => setOutsidePage(page - 1)}>Previous neighbours</button>
              <button type="button" disabled={last >= total} onClick={() => setOutsidePage(page + 1)}>Next neighbours</button>
            </>
          )}
        </div>
      )}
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
