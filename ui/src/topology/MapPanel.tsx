// The panel of the selected card of the map: the facts of a device, its
// links and its endpoints, and the actions of the device.
import { useEffect, useState } from "preact/hooks";
import { tableRows } from "../api/client";
import { HatchText } from "../page/Hatch";
import { Pill } from "../page/Pill";
import { Panel } from "../page/Panel";
import { VirtualRows } from "../page/VirtualRows";
import { utcText } from "../page/frame";
import { SIZE } from "../theme";
import { ConfigSources } from "../whatif/ConfigSources";
import { LayerEditor } from "../whatif/LayerEditor";
import type { EditFormKind, EditIn } from "../whatif/model";
import { type EndpointRow, FACT_LABELS, type PanelLink, type PanelSession, endpointItems, endpointRowsOf, panelLinks, panelSessions, speedOf } from "./draw";
import { type Layer, type MapGraph, deviceId, groupId, isTwinDevice } from "./graph";
import { type FactValue, deviceFacts, deviceFactsParams, endpointsParams, entryPoint } from "./select";

/** The endpoints that one request reads. */
const PAGE = 100;

const NOT_KNOWN = "not known";

interface PanelEdit {
  seq: number;
  kind: EditFormKind;
  iface: string;
  section?: string;
  baseHash?: string;
  text?: string;
}

function Value(props: { v: string | null; title?: string | null }) {
  return props.v === null ? <HatchText title={props.title ?? undefined}>{NOT_KNOWN}</HatchText> : <span class="t-value">{props.v}</span>;
}

function factText(f: FactValue): string | null {
  if (f.value !== null && f.fact === "collected_at") {
    const t = Date.parse(f.value);
    return Number.isNaN(t) ? f.value : utcText(t);
  }
  return f.value;
}

function Facts(props: { twin: string; device: string }) {
  const [facts, setFacts] = useState<{ device: string; list: FactValue[] | null } | null>(null);
  useEffect(() => {
    let live = true;
    tableRows(props.twin, "devices", deviceFactsParams(props.device))
      .then((t) => {
        if (live) setFacts({ device: props.device, list: deviceFacts(t.columns, t.rows) });
      })
      .catch(() => {
        if (live) setFacts({ device: props.device, list: null });
      });
    return () => {
      live = false;
    };
  }, [props.twin, props.device]);
  if (!facts || facts.device !== props.device || facts.list === null) return null;
  const shown = facts.list.filter((f) => f.fact !== "store_device" || (f.value !== null && f.value !== props.device));
  return (
    <div class="map-facts">
      {shown.map((f) => (
        <>
          <span class="t-label">{FACT_LABELS[f.fact] ?? f.fact}</span>
          <Value v={factText(f)} title={f.reason} />
        </>
      ))}
    </div>
  );
}

function Links(props: { rows: PanelLink[]; layer: Layer; resetKey: string; onShow: (id: string) => void }) {
  const [current, setCurrent] = useState<number | null>(null);
  useEffect(() => setCurrent(null), [props.resetKey]);
  const overlay = props.layer === "overlay";
  const head = overlay ? ["peer", "source", "vni"] : ["port", "peer", "speed"];
  return (
    <section class="map-section">
      <h3 class="t-section">Links</h3>
      <VirtualRows
        id="map-links"
        label="Links"
        class="map-list map-links"
        count={props.rows.length}
        estimate={SIZE.button}
        current={current}
        onCurrent={setCurrent}
        onActivate={(i) => props.onShow(props.rows[i]!.far)}
        resetKey={props.resetKey}
        headHeight={SIZE.button}
        head={
          <div class="map-row head">
            {head.map((h) => (
              <span class="t-label">{h}</span>
            ))}
          </div>
        }
        row={(i) => {
          const r = props.rows[i]!;
          return overlay ? (
            <div class="map-row">
              <span class="t-value">
                {r.farLabel}
                {r.farPort ? ` ${r.farPort}` : ""}
              </span>
              <Value v={r.near} />
              <Value v={r.vnis} />
            </div>
          ) : (
            <div class="map-row">
              <Value v={r.near} />
              <span class="t-value">
                {r.farLabel}
                {r.farPort ? ` ${r.farPort}` : ""}
              </span>
              <Value v={speedOf(r)} />
            </div>
          );
        }}
      />
    </section>
  );
}

const STATE_TONE = { up: "deliver", down: "drop", unknown: "unknown" } as const;

function Sessions(props: { rows: PanelSession[]; resetKey: string; onShow: (id: string) => void }) {
  const [current, setCurrent] = useState<number | null>(null);
  useEffect(() => setCurrent(null), [props.resetKey]);
  return (
    <section class="map-section">
      <h3 class="t-section">Sessions</h3>
      <VirtualRows
        id="map-sessions"
        label="Sessions"
        class="map-list map-links"
        count={props.rows.length}
        estimate={SIZE.button}
        current={current}
        onCurrent={setCurrent}
        onActivate={(i) => props.onShow(props.rows[i]!.far)}
        resetKey={props.resetKey}
        headHeight={SIZE.button}
        head={
          <div class="map-row map-session head">
            {["peer", "protocol", "local", "remote", "state"].map((h) => (
              <span class="t-label">{h}</span>
            ))}
          </div>
        }
        row={(i) => {
          const r = props.rows[i]!;
          return (
            <div class="map-row map-session">
              <span class="t-value">{r.farLabel}</span>
              <span class="map-session-protocol">
                <span class="t-value">{r.protocol}</span>
                {r.families.length > 0 ? <span class="t-index muted">{r.families.join(", ")}</span> : null}
              </span>
              <Value v={r.near} />
              <Value v={r.farEnd} />
              <span>
                <Pill tone={STATE_TONE[r.state]}>{r.words}</Pill>
              </span>
            </div>
          );
        }}
      />
    </section>
  );
}

interface Page {
  device: string;
  rows: EndpointRow[];
  cursor: string | null;
  busy: boolean;
}

function Endpoints(props: { twin: string; device: string }) {
  const [page, setPage] = useState<Page>({ device: "", rows: [], cursor: null, busy: false });
  const [current, setCurrent] = useState<number | null>(null);
  const [query, setQuery] = useState("");

  const load = (device: string, cursor: string | null, rows: EndpointRow[]) => {
    setPage({ device, rows, cursor, busy: true });
    tableRows(props.twin, "attachments", { ...endpointsParams(device, PAGE, cursor), columns: "host,address,interface", sort: "interface,host,address" })
      .then((t) => setPage((p) => (p.device === device ? { device, rows: [...rows, ...endpointRowsOf(t)], cursor: t.next_cursor ?? null, busy: false } : p)))
      .catch(() => setPage((p) => (p.device === device ? { ...p, cursor: null, busy: false } : p)));
  };

  useEffect(() => {
    setCurrent(null);
    setQuery("");
    load(props.device, null, []);
  }, [props.twin, props.device]);

  const rows = page.device === props.device ? page.rows : [];
  const needle = query.trim().toLowerCase();
  const filtered = needle
    ? rows.filter((r) => [r.host, r.address, r.interface].some((v) => v !== null && v.toLowerCase().includes(needle)))
    : rows;
  const items = endpointItems(filtered);
  return (
    <section class="map-section fill">
      <h3 class="t-section">Endpoints</h3>
      <input
        type="search"
        class="t-value map-endpoints-filter"
        value={query}
        placeholder="Filter endpoints"
        aria-label="Filter endpoints"
        onInput={(e) => setQuery(e.currentTarget.value)}
      />
      <VirtualRows
        id="map-endpoints"
        label="Endpoints"
        class="map-list map-endpoints"
        count={items.length}
        estimate={SIZE.button}
        current={current}
        onCurrent={setCurrent}
        resetKey={`${props.device}\u0000${needle}`}
        onEnd={page.cursor && !page.busy ? () => load(page.device, page.cursor, page.rows) : undefined}
        headHeight={SIZE.button}
        head={
          <div class="map-row map-endpoint head">
            <span class="t-label">host</span>
            <span class="t-label">address</span>
          </div>
        }
        row={(i) => {
          const item = items[i]!;
          return item.kind === "interface" ? (
            <div class="map-row map-endpoint-group">
              <span class="t-label">interface</span>
              <Value v={item.interface} />
              <span class="t-index muted">{item.count}</span>
            </div>
          ) : (
            <div class="map-row map-endpoint">
              <Value v={item.row.host} />
              <Value v={item.row.address} />
            </div>
          );
        }}
      />
    </section>
  );
}

/** The panel of a card: a device, the endpoints of a device, an endpoint of a path, or a neighbour outside the twin. */
export function MapPanel(props: {
  twin: string;
  graph: MapGraph;
  layer: Layer;
  id: string;
  onClose: () => void;
  onShow: (id: string) => void;
  onFunctions?: (device: string) => void;
  onEntryPoint?: (ingress: string) => void;
  /** The action that adds the neighbours of a device to the scope, or null when the scope has them. */
  onExpand: (device: string) => (() => void) | null;
  /** Adds a layer to the active draft or scenario, or to a new draft. */
  onWhatIfEdit?: (title: string | null, edits: EditIn[]) => Promise<void>;
  canReadSources?: boolean;
  canReadDevices?: boolean;
  canReadAttachments?: boolean;
  returnFocus?: { current: HTMLElement | null };
}) {
  const canReadSources = props.canReadSources !== false;
  const canReadDevices = props.canReadDevices !== false;
  const canReadAttachments = props.canReadAttachments !== false;
  const [editKind, setEditKind] = useState<PanelEdit | null>(null);
  const [editBusy, setEditBusy] = useState(false);
  const [configOpen, setConfigOpen] = useState(false);
  useEffect(() => {
    setEditKind(null);
    setConfigOpen(false);
  }, [props.id]);

  const openEdit = (next: Omit<PanelEdit, "seq">) => {
    setEditKind((prev) => ({ ...next, seq: (prev?.seq ?? 0) + 1 }));
  };

  const n = props.graph.node.get(props.id);
  if (!n) return null;
  const device = n.device;
  const hasEndpoints = device !== null && (props.graph.node.get(groupId(device))?.count ?? 0) > 0;
  const twinDevice = isTwinDevice(n);
  const expand = twinDevice && device !== null ? props.onExpand(device) : null;
  const canWhatIf = twinDevice && device !== null && props.onWhatIfEdit !== undefined;
  const underlay = props.layer === "underlay";
  const links = panelLinks(props.graph, props.id, underlay ? "physical" : props.layer);

  const runEdit = async (title: string | null, edits: EditIn[]) => {
    if (!props.onWhatIfEdit) return;
    setEditBusy(true);
    try {
      await props.onWhatIfEdit(title, edits);
      setEditKind(null);
    } finally {
      setEditBusy(false);
    }
  };

  const quickDown = (iface: string) => {
    if (!device) return;
    const target = `${device}:${iface}`;
    void runEdit(`Link down ${target}`, [{ kind: "state", text: `link-down ${target}` }]);
  };

  const hasDeviceFoot = device !== null && (expand || props.onFunctions || props.onEntryPoint);
  const deviceFoot = hasDeviceFoot ? (
    <>
      {expand ? (
        <button type="button" onClick={expand}>
          Show neighbours
        </button>
      ) : null}
      {props.onFunctions ? (
        <button type="button" onClick={() => props.onFunctions!(device!)}>
          View functions
        </button>
      ) : null}
      {props.onEntryPoint ? (
        <button type="button" onClick={() => props.onEntryPoint!(entryPoint(device!))}>
          Use as entry point
        </button>
      ) : null}
    </>
  ) : undefined;

  if (twinDevice && device !== null) {
    const firstPort = links.find((l) => l.near !== null)?.near ?? "";
    return (
      <Panel title={<span class="t-value strong">{device}</span>} label={device} onClose={props.onClose} foot={deviceFoot} returnFocus={props.returnFocus} class="map-panel">
        {canReadDevices ? <Facts twin={props.twin} device={device} /> : null}
        {canWhatIf ? (
          <section class="map-section">
            <h3 class="t-section">What-If</h3>
            <div class="group">
              <button type="button" disabled={editBusy} onClick={() => openEdit({ kind: "link-down", iface: firstPort })}>
                Link down
              </button>
              <button
                type="button"
                disabled={editBusy}
                onClick={() => void runEdit(`Device down ${device}`, [{ kind: "state", text: `device-down ${device}` }])}
              >
                Device down
              </button>
              <button
                type="button"
                disabled={editBusy}
                onClick={() => void runEdit(`Drain ${device}`, [{ kind: "macro", text: `drain-device ${device}` }])}
              >
                Drain
              </button>
              <button type="button" disabled={editBusy} onClick={() => openEdit({ kind: "ospf-cost", iface: firstPort })}>
                OSPF cost
              </button>
              <button type="button" disabled={editBusy} onClick={() => openEdit({ kind: "merge-snippet", iface: "" })}>
                Config edit
              </button>
            </div>
            {editKind ? (
              <LayerEditor
                key={editKind.seq}
                twin={props.twin}
                initialKind={editKind.kind}
                initialDevice={device}
                initialIface={editKind.iface}
                initialSection={editKind.section}
                initialBaseHash={editKind.baseHash}
                initialText={editKind.text}
                busy={editBusy}
                onSubmit={(title, edits) => void runEdit(title, edits)}
                onCancel={() => setEditKind(null)}
              />
            ) : null}
          </section>
        ) : null}
        {canReadSources ? (
          <section class="map-section">
            <div class="whatif-config-bar">
              <h3 class="t-section">Config</h3>
              <button type="button" onClick={() => setConfigOpen((v) => !v)}>
                {configOpen ? "Hide config" : "View config"}
              </button>
            </div>
            {configOpen ? (
              <ConfigSources
                twin={props.twin}
                device={device}
                autoLoad
                onUseSnippet={canWhatIf ? (section, text) => openEdit({ kind: "merge-snippet", iface: "", section, text }) : undefined}
                onUsePatch={canWhatIf ? (section, text) => openEdit({ kind: "patch-stanza", iface: "", section, text }) : undefined}
                onUseReplace={
                  canWhatIf ? (section, hash, text) => openEdit({ kind: "replace-section", iface: "", section, baseHash: hash ?? "", text }) : undefined
                }
              />
            ) : null}
          </section>
        ) : null}
        {underlay ? (
          <Sessions rows={panelSessions(props.graph, props.id)} resetKey={props.id} onShow={props.onShow} />
        ) : (
          <Links rows={links} layer={props.layer} resetKey={`${props.id}|${props.layer}`} onShow={props.onShow} />
        )}
        {props.layer === "physical" && canWhatIf && links.some((l) => l.near !== null) ? (
          <div class="whatif-tag-list">
            {links
              .filter((l) => l.near !== null)
              .slice(0, 8)
              .map((l, i) => (
                <button key={i} type="button" class="t-index" disabled={editBusy} onClick={() => quickDown(l.near!)}>
                  Down {l.near}
                </button>
              ))}
          </div>
        ) : null}
        {hasEndpoints && canReadAttachments ? <Endpoints twin={props.twin} device={device} /> : null}
      </Panel>
    );
  }
  if (n.kind === "endpoints" && device !== null) {
    return (
      <Panel title={<span class="t-value strong">{device}</span>} label={device} onClose={props.onClose} foot={deviceFoot} returnFocus={props.returnFocus} class="map-panel">
        {canReadAttachments ? <Endpoints twin={props.twin} device={device} /> : null}
      </Panel>
    );
  }
  if (n.kind === "endpoint" && device !== null) {
    const row = panelLinks(props.graph, props.id, "physical").find((r) => r.far === deviceId(device));
    const port = row?.farPort ?? null;
    return (
      <Panel
        title={<span class="t-value strong">{n.label}</span>}
        label={n.label}
        onClose={props.onClose}
        returnFocus={props.returnFocus}
        class="map-panel"
        foot={
          props.onEntryPoint ? (
            <button type="button" onClick={() => props.onEntryPoint!(entryPoint(device, port))}>
              Use as entry point
            </button>
          ) : undefined
        }
      >
        <div class="map-facts">
          <span class="t-label">device</span>
          <span class="t-value">{device}</span>
          <span class="t-label">interface</span>
          <Value v={port} />
        </div>
      </Panel>
    );
  }
  return (
    <Panel title={<span class="t-value strong">{n.label}</span>} label={n.label} onClose={props.onClose} returnFocus={props.returnFocus} class="map-panel">
      <Links rows={panelLinks(props.graph, props.id, props.layer)} layer={props.layer} resetKey={`${props.id}|${props.layer}`} onShow={props.onShow} />
    </Panel>
  );
}
