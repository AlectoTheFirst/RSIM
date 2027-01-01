// The panel of the selected card of the map: the facts of a device, its
// links, sessions and endpoints, What-If actions and navigation.
import { NO_FILL } from "../page/nofill";
import { useEffect, useState } from "preact/hooks";
import { useRowPages } from "../page/rowPages";
import { HatchText } from "../page/Hatch";
import { Icon } from "../page/Icon";
import { Pill } from "../page/Pill";
import { Panel } from "../page/Panel";
import { VirtualRows } from "../page/VirtualRows";
import { utcText } from "../page/frame";
import { toast, toastProblem } from "../page/notes";
import { SIZE } from "../theme";
import { ConfigDialog } from "../whatif/ConfigDialog";
import { LayerEditor } from "../whatif/LayerEditor";
import type { EditIn } from "../whatif/model";
import { FACT_LABELS, type PanelLink, type PanelSession, endpointItems, endpointRowsOf, panelLinks, panelSessions, speedOf } from "./draw";
import { type Layer, type MapGraph, deviceId, groupId, isTwinDevice } from "./graph";
import { usePanelEdit } from "./panelEdit";
import { useDeviceFacts } from "./panelFacts";
import { type FactValue, endpointsParams, entryPoint } from "./select";

/** The endpoints that one request reads. */
const PAGE = 100;

const NOT_KNOWN = "not known";

function Value(props: { v: string | null; title?: string | null; muted?: boolean }) {
  return props.v === null ? (
    <HatchText title={props.title ?? undefined}>{NOT_KNOWN}</HatchText>
  ) : (
    <span class={props.muted ? "t-index muted" : "t-value"}>{props.v}</span>
  );
}

function copyFact(value: string, label: string) {
  navigator.clipboard
    .writeText(value)
    .then(() => toast(`${label} copied`))
    .catch(() => toastProblem(`${label} not copied`));
}

const COPYABLE_FACTS = new Set(["management_address", "serial"]);

function factText(f: FactValue): string | null {
  if (f.value !== null && f.fact === "collected_at") {
    const t = Date.parse(f.value);
    return Number.isNaN(t) ? f.value : utcText(t);
  }
  return f.value;
}

function FactsCard(props: { list: readonly FactValue[] | null; problem: string | null; device: string; omit?: ReadonlySet<string> }) {
  if (props.problem !== null) return <div class="c-drop t-body">{props.problem}</div>;
  if (props.list === null) return null;
  const shown = props.list.filter(
    (f) =>
      (!props.omit?.has(f.fact) || f.value === null) &&
      (f.fact !== "store_device" || (f.value !== null && f.value !== props.device)),
  );
  if (shown.length === 0) return null;
  return (
    <div class="map-facts-card">
      <div class="map-facts">
        {shown.map((f) => {
          const val = factText(f);
          const label = FACT_LABELS[f.fact] ?? f.fact;
          return (
            <>
              <span class="t-label">{label}</span>
              <span class="map-fact-value">
                <Value v={val} title={f.reason} />
                {val !== null && COPYABLE_FACTS.has(f.fact) ? (
                  <button type="button" class="icon small map-copy-btn" aria-label={`Copy ${label.toLowerCase()}`} onClick={() => copyFact(val, label)}>
                    <Icon name="copy" size={SIZE.iconSmall} />
                  </button>
                ) : null}
              </span>
            </>
          );
        })}
      </div>
    </div>
  );
}

function Links(props: {
  rows: PanelLink[];
  layer: Layer;
  resetKey: string;
  fill?: boolean;
  onShow: (id: string) => void;
  onQuickDown?: (iface: string) => void;
  editBusy?: boolean;
}) {
  const [current, setCurrent] = useState<number | null>(null);
  useEffect(() => setCurrent(null), [props.resetKey]);
  const overlay = props.layer === "overlay";
  const title = overlay ? "Tunnels" : "Links";
  return (
    <section class={props.fill ? "map-section fill" : "map-section"}>
      <div class="map-section-head">
        <h3 class="t-section">{title}</h3>
        <span class="t-index muted">{props.rows.length}</span>
      </div>
      {props.rows.length === 0 ? (
        <div class="empty muted">{overlay ? "No overlay tunnels" : "No links"}</div>
      ) : (
        <VirtualRows
          id="map-links"
          label={title}
          class="map-list map-links"
          count={props.rows.length}
          estimate={SIZE.mapLinkRow}
          current={current}
          onCurrent={setCurrent}
          onActivate={(i) => props.onShow(props.rows[i]!.far)}
          resetKey={props.resetKey}
          row={(i) => {
            const r = props.rows[i]!;
            if (overlay) {
              return (
                <div class="map-link-row">
                  <div class="map-link-top">
                    <span class="t-value strong map-link-peer">{r.farLabel}</span>
                    {r.vnis ? <span class="t-index muted map-link-meta">VNI {r.vnis}</span> : null}
                  </div>
                  <div class="map-link-ports t-index muted">
                    <span class="map-port-token">{r.near ?? NOT_KNOWN}</span>
                    <span class="map-port-arrow" aria-hidden="true">→</span>
                    <span class="map-port-token">{r.farPort ?? NOT_KNOWN}</span>
                  </div>
                </div>
              );
            }
            const speed = speedOf(r);
            return (
              <div class="map-link-row">
                <div class="map-link-top">
                  <span class="t-value strong map-link-peer">{r.farLabel}</span>
                  <span class="map-link-right">
                    {speed ? <span class="t-index muted map-link-meta">{speed}</span> : null}
                    {props.onQuickDown && r.near !== null ? (
                      <button
                        type="button"
                        class="map-link-down t-index"
                        disabled={props.editBusy}
                        aria-label={`Down ${r.near}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          props.onQuickDown!(r.near!);
                        }}
                      >
                        Down
                      </button>
                    ) : null}
                  </span>
                </div>
                <div class="map-link-ports t-index muted">
                  <span class="map-port-token">{r.near ?? NOT_KNOWN}</span>
                  {r.farPort ? (
                    <>
                      <span class="map-port-arrow" aria-hidden="true">→</span>
                      <span class="map-port-token">{r.farPort}</span>
                    </>
                  ) : null}
                </div>
              </div>
            );
          }}
        />
      )}
    </section>
  );
}

const STATE_TONE = { up: "deliver", down: "drop", unknown: "unknown" } as const;

function Sessions(props: { rows: PanelSession[]; resetKey: string; fill?: boolean; onShow: (id: string) => void }) {
  const [current, setCurrent] = useState<number | null>(null);
  useEffect(() => setCurrent(null), [props.resetKey]);
  return (
    <section class={props.fill ? "map-section fill" : "map-section"}>
      <div class="map-section-head">
        <h3 class="t-section">Sessions</h3>
        <span class="t-index muted">{props.rows.length}</span>
      </div>
      {props.rows.length === 0 ? (
        <div class="empty muted">No underlay sessions</div>
      ) : (
        <VirtualRows
          id="map-sessions"
          label="Sessions"
          class="map-list map-links"
          count={props.rows.length}
          estimate={SIZE.mapLinkRow}
          current={current}
          onCurrent={setCurrent}
          onActivate={(i) => props.onShow(props.rows[i]!.far)}
          resetKey={props.resetKey}
          row={(i) => {
            const r = props.rows[i]!;
            return (
              <div class="map-link-row">
                <div class="map-link-top">
                  <span class="map-link-peer-group">
                    <span class="t-value strong map-link-peer">{r.farLabel}</span>
                    <span class="t-index muted">{r.protocol}</span>
                  </span>
                  <Pill tone={STATE_TONE[r.state]}>{r.words}</Pill>
                </div>
                <div class="map-link-ports t-index muted">
                  <span class="map-port-token">{r.near ?? NOT_KNOWN}</span>
                  <span class="map-port-arrow" aria-hidden="true">→</span>
                  <span class="map-port-token">{r.farEnd ?? NOT_KNOWN}</span>
                  {r.families.length > 0 ? <span class="map-port-family">{r.families.join(", ")}</span> : null}
                </div>
              </div>
            );
          }}
        />
      )}
    </section>
  );
}

function Endpoints(props: { twin: string; device: string }) {
  const [current, setCurrent] = useState<number | null>(null);
  const [query, setQuery] = useState("");
  const page = useRowPages(props.twin, "attachments", {
    ...endpointsParams(props.device, PAGE, null), columns: "host,address,interface", sort: "interface,host,address",
  });
  const needle = query.trim().toLowerCase();
  useEffect(() => setQuery(""), [props.twin, props.device]);
  useEffect(() => setCurrent(null), [props.twin, props.device, needle]);
  useEffect(() => {
    if (needle && page.more && !page.busy) page.load();
  }, [needle, page.more, page.busy, page.rows]);
  const rows = endpointRowsOf(page);
  const filtered = needle
    ? rows.filter((r) => [r.host, r.address, r.interface].some((v) => v !== null && v.toLowerCase().includes(needle)))
    : rows;
  const items = endpointItems(filtered);
  return (
    <section class="map-section fill">
      <div class="map-section-head">
        <h3 class="t-section">Endpoints</h3>
        <span class="t-index muted">{filtered.length}</span>
      </div>
      {page.problem && <div class="c-drop t-body">{page.problem}</div>}
      {needle && (page.more || page.busy) && <div role="status">Searching beyond {page.rows.length} rows</div>}
      <input {...NO_FILL}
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
        resetKey={`${props.twin}\u0000${props.device}\u0000${needle}`}
        onEnd={page.more && !page.busy ? page.load : undefined}
        headHeight={SIZE.button}
        head={
          <div class="map-row map-endpoint head">
            <span class="t-label">Host</span>
            <span class="t-label">Address</span>
          </div>
        }
        row={(i) => {
          const item = items[i]!;
          return item.kind === "interface" ? (
            <div class="map-row map-endpoint-group">
              <span class="t-label">Interface</span>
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

/** Device inspector panel with loaded facts in header + body. */
function TwinDevicePanel(props: {
  twin: string;
  device: string;
  graph: MapGraph;
  layer: Layer;
  id: string;
  hasEndpoints: boolean;
  expand: (() => void) | null;
  canWhatIf: boolean;
  canReadSources: boolean;
  canReadDevices: boolean;
  canReadAttachments: boolean;
  onClose: () => void;
  onShow: (id: string) => void;
  onFunctions?: (device: string) => void;
  onEntryPoint?: (ingress: string) => void;
  onWhatIfEdit?: (title: string | null, edits: EditIn[]) => Promise<void>;
  returnFocus?: { current: HTMLElement | null };
}) {
  const { device, graph, id, layer, twin } = props;
  const facts = useDeviceFacts(props.canReadDevices ? twin : "", props.canReadDevices ? device : "");
  const { edit: editKind, busy: editBusy, open: openEdit, close: closeEdit, run: writeEdit } = usePanelEdit(props.onWhatIfEdit, id);
  const [configOpen, setConfigOpen] = useState(false);
  useEffect(() => {
    setConfigOpen(false);
  }, [id]);

  const underlay = layer === "underlay";
  const links = panelLinks(graph, id, underlay ? "physical" : layer);
  const sessions = underlay ? panelSessions(graph, id) : [];
  const firstPort = links.find((l) => l.near !== null)?.near ?? "";
  const showEndpoints = props.hasEndpoints && props.canReadAttachments;

  const vendorFact = facts.list?.find((f) => f.fact === "vendor")?.value ?? null;
  const platformFact = facts.list?.find((f) => f.fact === "platform")?.value ?? null;
  const headerTag = [vendorFact, platformFact].filter(Boolean).join(" · ");
  const omitFacts = new Set<string>();
  if (vendorFact) omitFacts.add("vendor");
  if (platformFact) omitFacts.add("platform");

  const runEdit = async (title: string | null, edits: EditIn[]) => {
    const reason = await writeEdit(title, edits);
    if (reason !== null) toastProblem(reason);
  };

  const quickDown = (iface: string) => {
    const target = `${device}:${iface}`;
    void runEdit(`Link down ${target}`, [{ kind: "state", text: `link-down ${target}` }]);
  };

  const hasFoot = props.canReadSources || props.expand || props.onFunctions || props.onEntryPoint;
  const foot = hasFoot ? (
    <>
      {props.canReadSources ? (
        <button type="button" onClick={() => setConfigOpen(true)}>
          View config
        </button>
      ) : null}
      {props.onFunctions ? (
        <button type="button" onClick={() => props.onFunctions!(device)}>
          View functions
        </button>
      ) : null}
      {props.expand ? (
        <button type="button" onClick={props.expand}>
          Show neighbours
        </button>
      ) : null}
      {props.onEntryPoint ? (
        <button type="button" class="primary" onClick={() => props.onEntryPoint!(entryPoint(device))}>
          Use as entry point
        </button>
      ) : null}
    </>
  ) : undefined;

  return (
    <Panel
      title={<span class="t-value strong">{device}</span>}
      head={headerTag ? <span class="t-index muted map-head-meta">{headerTag}</span> : undefined}
      label={device}
      onClose={props.onClose}
      foot={foot}
      returnFocus={props.returnFocus}
      class="map-panel"
    >
      {props.canReadDevices ? <FactsCard list={facts.list} problem={facts.problem} device={device} omit={omitFacts} /> : null}
      {underlay ? (
        <Sessions rows={sessions} resetKey={id} fill={!showEndpoints} onShow={props.onShow} />
      ) : (
        <Links
          rows={links}
          layer={layer}
          resetKey={`${id}|${layer}`}
          fill={!showEndpoints}
          onShow={props.onShow}
          onQuickDown={layer === "physical" && props.canWhatIf ? quickDown : undefined}
          editBusy={editBusy}
        />
      )}
      {showEndpoints ? <Endpoints twin={twin} device={device} /> : null}
      {props.canWhatIf ? (
        <section class="map-whatif-box">
          <div class="map-section-head">
            <h3 class="t-section">What-If</h3>
          </div>
          <div class="map-whatif-actions">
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
            <button type="button" disabled={editBusy} onClick={() => openEdit({ kind: "link-down", iface: firstPort })}>
              Link down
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
              twin={twin}
              initialKind={editKind.kind}
              initialDevice={device}
              initialIface={editKind.iface}
              initialSection={editKind.section}
              initialBaseHash={editKind.baseHash}
              initialText={editKind.text}
              busy={editBusy}
              onSubmit={writeEdit}
              onCancel={closeEdit}
            />
          ) : null}
        </section>
      ) : null}
      {configOpen ? (
        <ConfigDialog
          twin={twin}
          device={device}
          onClose={() => setConfigOpen(false)}
          onUseSnippet={props.canWhatIf ? (section, text) => openEdit({ kind: "merge-snippet", iface: "", section, text }) : undefined}
          onUsePatch={props.canWhatIf ? (section, text) => openEdit({ kind: "patch-stanza", iface: "", section, text }) : undefined}
          onUseReplace={
            props.canWhatIf ? (section, hash, text) => openEdit({ kind: "replace-section", iface: "", section, baseHash: hash ?? "", text }) : undefined
          }
        />
      ) : null}
    </Panel>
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

  const n = props.graph.node.get(props.id);
  if (!n) return null;
  const device = n.device;
  const hasEndpoints = device !== null && (props.graph.node.get(groupId(device))?.count ?? 0) > 0;
  const twinDevice = isTwinDevice(n);
  const expand = twinDevice && device !== null ? props.onExpand(device) : null;
  const canWhatIf = twinDevice && device !== null && props.onWhatIfEdit !== undefined;

  if (twinDevice && device !== null) {
    return (
      <TwinDevicePanel
        twin={props.twin}
        device={device}
        graph={props.graph}
        layer={props.layer}
        id={props.id}
        hasEndpoints={hasEndpoints}
        expand={expand}
        canWhatIf={canWhatIf}
        canReadSources={canReadSources}
        canReadDevices={canReadDevices}
        canReadAttachments={canReadAttachments}
        onClose={props.onClose}
        onShow={props.onShow}
        onFunctions={props.onFunctions}
        onEntryPoint={props.onEntryPoint}
        onWhatIfEdit={props.onWhatIfEdit}
        returnFocus={props.returnFocus}
      />
    );
  }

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
        <button type="button" class="primary" onClick={() => props.onEntryPoint!(entryPoint(device!))}>
          Use as entry point
        </button>
      ) : null}
    </>
  ) : undefined;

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
            <button type="button" class="primary" onClick={() => props.onEntryPoint!(entryPoint(device, port))}>
              Use as entry point
            </button>
          ) : undefined
        }
      >
        <div class="map-facts-card">
          <div class="map-facts">
            <span class="t-label">Device</span>
            <span class="t-value">{device}</span>
            <span class="t-label">Interface</span>
            <Value v={port} />
          </div>
        </div>
      </Panel>
    );
  }
  return (
    <Panel title={<span class="t-value strong">{n.label}</span>} label={n.label} onClose={props.onClose} returnFocus={props.returnFocus} class="map-panel">
      <Links rows={panelLinks(props.graph, props.id, props.layer)} layer={props.layer} resetKey={`${props.id}|${props.layer}`} fill onShow={props.onShow} />
    </Panel>
  );
}
