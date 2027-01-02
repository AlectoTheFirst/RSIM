// The What-If model: the active session (a draft or a named scenario), the
// scenario list groups, layer edit builders, parsers and validators, topology
// overlay extraction, impact summaries and filtering, and CLI command
// formatting.
import { checkIn } from "../page/fields";
import { traceFields } from "../page/query";
import { ANY_FLAGS } from "../page/tcpFlags";
import type { TwinRef } from "../api/client";
import type { components } from "../api/schema";
import { headerValues, pairedFields, partFields } from "../ladder/setLayout";

export type ScenarioBrief = components["schemas"]["ScenarioBrief"];
export type ScenarioOut = components["schemas"]["ScenarioOut"];
export type LayerOut = components["schemas"]["LayerOut"];
export type RevisionOut = components["schemas"]["RevisionOut"];
export type PreviewOut = components["schemas"]["PreviewOut"];
export type EditIn = components["schemas"]["EditIn"];
export type PatchOp = components["schemas"]["PatchOp"];
export type PathStep = components["schemas"]["PathStep"];
export type ImpactOut = components["schemas"]["ImpactOut"];
export type RouteChange = components["schemas"]["RouteChange"];
export type SessionChange = components["schemas"]["SessionChange"];
export type ConvergenceChange = components["schemas"]["ConvergenceChange"];
export type AssertionChange = components["schemas"]["AssertionChange"];
export type SymmetryChange = components["schemas"]["SymmetryChange"];
export type Uncertain = components["schemas"]["Uncertain"];
export type UnhandledChange = components["schemas"]["UnhandledChange"];
export type SuiteBrief = components["schemas"]["SuiteBrief"];
export type BlastRadiusOut = components["schemas"]["BlastRadiusOut"];
export type BlastCause = components["schemas"]["BlastCause"];
export type BlastFlood = components["schemas"]["BlastFlood"];
export type ImpactKind = components["schemas"]["ImpactKind"];
export type ResultChange = components["schemas"]["ResultChange"];
export type PathChange = components["schemas"]["PathChange"];
export type PathSide = components["schemas"]["PathSide"];
export type SymmetryDiff = components["schemas"]["SymmetryDiff"];
export type SweepOut = components["schemas"]["SweepOut"];
export type SweepMember = components["schemas"]["SweepMember"];
export type PacketSetJson = components["schemas"]["PacketSetJson"];
export type SummaryResultJson = components["schemas"]["SummaryResultJson"];
export type QueryDiffOut = components["schemas"]["QueryDiffOut"];
export type BranchChange = components["schemas"]["BranchChange"];

export type ScenarioSpec = components["schemas"]["ScenarioSpec"];
export type ScenarioOrigin = components["schemas"]["ScenarioOrigin"];
export type BaseState = components["schemas"]["BaseState"];

/** The active what-if session held by the page: a private draft, or a named scenario of the server. */
export type WhatIfSession = { kind: "draft"; scenario: ScenarioOut } | { kind: "named"; scenario: ScenarioOut };

export type WhatIfMode = "base" | "scenario";

/** Refresh the label without changing a draft or moving its layers to a new base. */
export function sessionForStore(
  session: WhatIfSession | null,
  store: Pick<TwinRef, "held" | "previous"> | undefined,
  replaced: string | null = null,
): WhatIfSession | null {
  if (!session) return null;
  const sc = session.scenario;
  let state = sc.base_state;
  if (replaced === sc.twin.id) state = "stale";
  else if (store?.held && store.held >= sc.base) {
    state = store.held === sc.base ? "current" : store.previous === sc.base ? "previous" : "stale";
  }
  return state === sc.base_state ? session : { ...session, scenario: { ...sc, base_state: state } };
}

/** A scenario URL can itself be the pin. Leave any separate snapshot pin alone. */
export function scenarioSelection(session: WhatIfSession | null, pin: string | null, mode: WhatIfMode) {
  const sc = session?.scenario;
  const stale = sc?.base_state === "stale";
  const scenarioPin = sc && pin === sc.twin.id;
  const expiredPin = stale && (scenarioPin || pin === sc.base);
  const basePin = expiredPin ? null : scenarioPin ? sc.base : pin;
  const effectiveMode: WhatIfMode = stale ? "base" : mode;
  return { stale, basePin, mode: effectiveMode };
}

/** The session of a scenario: a draft for the origin `draft`, else a named scenario. */
export function sessionOf(scenario: ScenarioOut): WhatIfSession {
  return scenario.origin === "draft" ? { kind: "draft", scenario } : { kind: "named", scenario };
}

/** True for a scenario of the origin `github_branch` or `github_pr`. */
export function isGithub(origin: ScenarioOrigin | null | undefined): boolean {
  return origin === "github_branch" || origin === "github_pr";
}

/**
 * Whether the user can change the layers of a session: a draft with
 * `rsim.whatif.read`, a workspace scenario with `rsim.whatif.write`, and a
 * GitHub scenario never.
 */
export function sessionEditable(session: WhatIfSession | null, canWrite: boolean): boolean {
  if (!session) return false;
  if (session.kind === "draft") return true;
  return canWrite && !isGithub(session.scenario.origin);
}

/** The text of the origin pill of a scenario. */
export function originLabel(s: { origin?: ScenarioOrigin; pr_number?: number | null }): string {
  switch (s.origin) {
    case "draft":
      return "draft";
    case "github_pr":
      return s.pr_number != null ? `PR #${s.pr_number}` : "PR";
    case "github_branch":
      return "github";
    default:
      return "workspace";
  }
}

/** The text of the freshness pill of a base state, or null with no state. */
export function freshnessLabel(state: BaseState | null | undefined): string | null {
  if (state === "stale") return "needs rebase";
  return state ?? null;
}

/** The short form of a Git commit, 7 hex digits. */
export function shortSha(sha: string | null | undefined): string | null {
  return sha ? sha.slice(0, 7) : null;
}

export type ScenarioGroupLabel = "Open PRs" | "Repository" | "Workspace" | "Draft";

/** One group of the scenario list. */
export interface ScenarioGroup {
  label: ScenarioGroupLabel;
  items: ScenarioBrief[];
}

/**
 * The scenario list in the groups `Open PRs`, `Repository`, `Workspace` and
 * `Draft`, each in name order, filtered by a case-insensitive substring of
 * the name, the description, the author, the branch or the PR number. A
 * group with no item is left out.
 */
export function groupScenarios(scenarios: readonly ScenarioBrief[], drafts: readonly ScenarioBrief[], query: string): ScenarioGroup[] {
  const matches = (s: ScenarioBrief) =>
    filterByQuery([s], query, (x) => [x.scenario, x.description, x.author, x.source_ref, x.pr_number != null ? `#${x.pr_number}` : null]).length > 0;
  const byName = (a: ScenarioBrief, b: ScenarioBrief) => a.scenario.localeCompare(b.scenario);
  const groups: ScenarioGroup[] = [
    { label: "Open PRs", items: scenarios.filter((s) => s.origin === "github_pr") },
    { label: "Repository", items: scenarios.filter((s) => s.origin === "github_branch") },
    { label: "Workspace", items: scenarios.filter((s) => !isGithub(s.origin) && s.origin !== "draft") },
    { label: "Draft", items: [...drafts, ...scenarios.filter((s) => s.origin === "draft")] },
  ];
  return groups
    .map((g) => ({ label: g.label, items: g.items.filter(matches).sort(byName) }))
    .filter((g) => g.items.length > 0);
}

/** The number of enabled layers in the active session. */
export function enabledLayerCount(session: WhatIfSession | null): number {
  if (!session) return 0;
  return session.scenario.layers.filter((l) => l.enabled).length;
}

/** The total number of layers in the active session. */
export function totalLayerCount(session: WhatIfSession | null): number {
  if (!session) return 0;
  return session.scenario.layers.length;
}

/** The twin identifier to evaluate for views when a session is active. */
export function activeTwinId(baseTwin: string, session: WhatIfSession | null, mode: WhatIfMode): string {
  if (!session || mode === "base" || session.scenario.base_state === "stale") return baseTwin;
  return session.scenario.twin.id;
}

/** The draft name of a draft twin `<snapshot>~d-<16 hex>~<hash>`, or null for another twin. */
export function draftOfTwin(twin: string): string | null {
  return /^[^~]+~(d-[0-9a-f]{16})~[^~]+$/.exec(twin)?.[1] ?? null;
}

/** Whether a string is a valid scenario name (`[a-z0-9-]`, 1..=63 bytes). */
export function scenarioNameError(name: string): string | null {
  const s = name.trim();
  if (!s) return "name is required";
  if (s.length > 63) return "at most 63 characters";
  if (!/^[a-z0-9-]+$/.test(s)) return "lowercase letters, digits and - only";
  if (/^d-[0-9a-f]{16}$/.test(s)) return "this name is reserved for drafts";
  return null;
}

/** All edit types offered in the layer composer. */
export type EditFormKind =
  | "link-down"
  | "device-down"
  | "link-add"
  | "link-override"
  | "session-down"
  | "session-up"
  | "external-route"
  | "ospf-cost"
  | "drain-device"
  | "fail-devices"
  | "fail-links"
  | "merge-snippet"
  | "patch-stanza"
  | "replace-section"
  | "add-device";

export const EDIT_GROUPS: readonly { label: string; items: readonly { kind: EditFormKind; label: string }[] }[] = [
  {
    label: "State",
    items: [
      { kind: "link-down", label: "Link down" },
      { kind: "device-down", label: "Device down" },
      { kind: "link-add", label: "Link add" },
      { kind: "link-override", label: "Link MTU" },
      { kind: "session-down", label: "Session down" },
      { kind: "session-up", label: "Session up" },
      { kind: "external-route", label: "External route" },
    ],
  },
  {
    label: "Semantic & macro",
    items: [
      { kind: "ospf-cost", label: "OSPF cost" },
      { kind: "drain-device", label: "Drain device" },
      { kind: "fail-devices", label: "Fail devices" },
      { kind: "fail-links", label: "Fail links" },
    ],
  },
  {
    label: "Config & topology",
    items: [
      { kind: "merge-snippet", label: "Config snippet" },
      { kind: "patch-stanza", label: "Patch stanza" },
      { kind: "replace-section", label: "Replace section" },
      { kind: "add-device", label: "Add device" },
    ],
  },
];

export interface EditDraft {
  kind: EditFormKind;
  device: string;
  iface: string;
  farDevice: string;
  farIface: string;
  vrf: string;
  protocol: "bgp" | "ospf";
  neighbor: string;
  prefix: string;
  routeVerb: "inject" | "withdraw";
  routeAttrs: string;
  numberValue: string;
  devicesList: string;
  section: string;
  baseHash: string;
  stanzaPath: string;
  patchOp: PatchOp;
  vendor: "vyos" | "nxos" | "iosxr" | "iosxe";
  text: string;
  /** The path of a loaded `patch-stanza` edit, used while `stanzaPath` equals its text form. */
  pathSteps: PathStep[] | null;
}

/** The 15 edit kinds of `EDIT_GROUPS`, in their order. */
export const EDIT_KINDS: readonly EditFormKind[] = EDIT_GROUPS.flatMap((g) => g.items.map((it) => it.kind));

/** The text form of a stanza path: the keys joined by ` / `, an index as `[n]`. */
export function stanzaPathText(path: readonly PathStep[]): string {
  return path.map((p) => (p.index != null ? `${p.key}[${p.index}]` : p.key)).join(" / ");
}

/** A `device:interface` target split at its first colon, or null. */
function splitTarget(t: string | undefined): [string, string] | null {
  if (!t) return null;
  const i = t.indexOf(":");
  return i > 0 && i < t.length - 1 ? [t.slice(0, i), t.slice(i + 1)] : null;
}

/**
 * The form of one edit for the layer composer, or null for an edit that no
 * form of `EDIT_KINDS` builds. `buildEditIn` of the result gives the same edit.
 */
export function draftFromEdit(e: EditIn): EditDraft | null {
  switch (e.kind) {
    case "merge-snippet":
      return { ...emptyDraft("merge-snippet", e.device), section: e.section, text: e.text };
    case "replace-section":
      return { ...emptyDraft("replace-section", e.device), section: e.section, baseHash: e.base_hash, text: e.text };
    case "patch-stanza":
      return {
        ...emptyDraft("patch-stanza", e.device),
        section: e.section,
        stanzaPath: stanzaPathText(e.path),
        pathSteps: e.path,
        patchOp: e.op,
        text: e.text ?? "",
      };
    case "add-device":
      return { ...emptyDraft("add-device", e.device), vendor: e.vendor as EditDraft["vendor"], text: e.text };
    default:
      break;
  }
  const p = e.text.trim().split(/\s+/);
  const [cmd] = p;
  if (e.kind === "state") {
    if (cmd === "link-down" && p.length === 2) {
      const t = splitTarget(p[1]);
      return t ? emptyDraft("link-down", t[0], t[1]) : null;
    }
    if (cmd === "device-down" && p.length === 2) return emptyDraft("device-down", p[1]);
    if (cmd === "link-add" && p.length === 3) {
      const a = splitTarget(p[1]);
      const b = splitTarget(p[2]);
      return a && b ? { ...emptyDraft("link-add", a[0], a[1]), farDevice: b[0], farIface: b[1] } : null;
    }
    if (cmd === "link-override" && p.length === 4 && p[2] === "mtu") {
      const t = splitTarget(p[1]);
      return t ? { ...emptyDraft("link-override", t[0], t[1]), numberValue: p[3]! } : null;
    }
    if ((cmd === "session-down" || cmd === "session-up") && p.length === 5 && (p[1] === "bgp" || p[1] === "ospf")) {
      return { ...emptyDraft(cmd, p[2]), protocol: p[1] as EditDraft["protocol"], vrf: p[3]!, neighbor: p[4]! };
    }
    if (cmd === "external-route" && p.length >= 6 && (p[1] === "inject" || p[1] === "withdraw")) {
      return {
        ...emptyDraft("external-route", p[2]),
        routeVerb: p[1] as EditDraft["routeVerb"],
        vrf: p[3]!,
        neighbor: p[4]!,
        prefix: p[5]!,
        routeAttrs: p.slice(6).join(" "),
      };
    }
    return null;
  }
  if (e.kind === "semantic") {
    if (cmd === "ospf-cost" && p.length === 3) {
      const t = splitTarget(p[1]);
      return t ? { ...emptyDraft("ospf-cost", t[0], t[1]), numberValue: p[2]! } : null;
    }
    return null;
  }
  if (cmd === "drain-device" && p.length === 2) return emptyDraft("drain-device", p[1]);
  if (cmd === "fail-selector" && p.length === 3 && p[1] === "devices") {
    return { ...emptyDraft("fail-devices"), devicesList: p[2]!.split(",").join(", ") };
  }
  if (cmd === "fail-selector" && p.length === 3 && p[1] === "links") {
    const [a, b, ...rest] = p[2]!.split(",");
    return a && b && rest.length === 0 ? { ...emptyDraft("fail-links", a), farDevice: b } : null;
  }
  return null;
}

export function emptyDraft(kind: EditFormKind = "link-down", device = "", iface = ""): EditDraft {
  return {
    kind,
    device,
    iface,
    farDevice: "",
    farIface: "",
    vrf: "default",
    protocol: "bgp",
    neighbor: "",
    prefix: "",
    routeVerb: "inject",
    routeAttrs: "",
    numberValue: kind === "link-override" ? "1500" : "100",
    devicesList: device,
    section: "config",
    baseHash: "",
    stanzaPath: "",
    patchOp: "set",
    vendor: "vyos",
    text: "",
    pathSteps: null,
  };
}

const word = (s: string) => s.trim();
const hasSpace = (s: string) => /\s/.test(s);

/** Validates `draft` and returns either an `EditIn` or a short error message. */
export function buildEditIn(d: EditDraft): { edit: EditIn } | { error: string } {
  const dev = word(d.device);
  const iface = word(d.iface);
  const reqTarget = (device: string, port: string, label = "device and interface") => {
    if (!device || !port) return `${label} required`;
    if (hasSpace(device) || hasSpace(port)) return `${label} cannot contain spaces`;
    return null;
  };
  switch (d.kind) {
    case "link-down": {
      const err = reqTarget(dev, iface);
      if (err) return { error: err };
      return { edit: { kind: "state", text: `link-down ${dev}:${iface}` } };
    }
    case "device-down": {
      if (!dev || hasSpace(dev)) return { error: "device required" };
      return { edit: { kind: "state", text: `device-down ${dev}` } };
    }
    case "link-add": {
      const farDev = word(d.farDevice);
      const farIface = word(d.farIface);
      const e1 = reqTarget(dev, iface, "near device and interface");
      if (e1) return { error: e1 };
      const e2 = reqTarget(farDev, farIface, "far device and interface");
      if (e2) return { error: e2 };
      return { edit: { kind: "state", text: `link-add ${dev}:${iface} ${farDev}:${farIface}` } };
    }
    case "link-override": {
      const err = reqTarget(dev, iface);
      if (err) return { error: err };
      const mtu = Number(word(d.numberValue));
      if (!Number.isInteger(mtu) || mtu < 68 || mtu > 65535) return { error: "MTU must be 68 to 65535" };
      return { edit: { kind: "state", text: `link-override ${dev}:${iface} mtu ${mtu}` } };
    }
    case "session-down":
    case "session-up": {
      if (!dev || hasSpace(dev)) return { error: "device required" };
      const vrf = word(d.vrf) || "default";
      const target = word(d.neighbor);
      if (!target || hasSpace(target)) return { error: d.protocol === "bgp" ? "neighbor address required" : "interface or router ID required" };
      return { edit: { kind: "state", text: `${d.kind} ${d.protocol} ${dev} ${vrf} ${target}` } };
    }
    case "external-route": {
      if (!dev || hasSpace(dev)) return { error: "device required" };
      const vrf = word(d.vrf) || "default";
      const nbr = word(d.neighbor);
      const pfx = word(d.prefix);
      if (!nbr || hasSpace(nbr)) return { error: "neighbor address required" };
      if (!pfx || hasSpace(pfx)) return { error: "prefix required" };
      const attrs = word(d.routeAttrs);
      const text = attrs
        ? `external-route ${d.routeVerb} ${dev} ${vrf} ${nbr} ${pfx} ${attrs}`
        : `external-route ${d.routeVerb} ${dev} ${vrf} ${nbr} ${pfx}`;
      return { edit: { kind: "state", text } };
    }
    case "ospf-cost": {
      const err = reqTarget(dev, iface);
      if (err) return { error: err };
      const cost = Number(word(d.numberValue));
      if (!Number.isInteger(cost) || cost < 1 || cost > 65535) return { error: "cost must be 1 to 65535" };
      return { edit: { kind: "semantic", text: `ospf-cost ${dev}:${iface} ${cost}` } };
    }
    case "drain-device": {
      if (!dev || hasSpace(dev)) return { error: "device required" };
      return { edit: { kind: "macro", text: `drain-device ${dev}` } };
    }
    case "fail-devices": {
      const names = d.devicesList
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
      if (names.length === 0 || names.some(hasSpace)) return { error: "comma-separated devices required" };
      return { edit: { kind: "macro", text: `fail-selector devices ${names.join(",")}` } };
    }
    case "fail-links": {
      const farDev = word(d.farDevice);
      if (!dev || !farDev || hasSpace(dev) || hasSpace(farDev) || dev === farDev) return { error: "two distinct devices required" };
      return { edit: { kind: "macro", text: `fail-selector links ${dev},${farDev}` } };
    }
    case "merge-snippet": {
      if (!dev) return { error: "device required" };
      const sec = word(d.section) || "config";
      if (!d.text.trim()) return { error: "config text required" };
      return { edit: { kind: "merge-snippet", device: dev, section: sec, text: d.text } };
    }
    case "replace-section": {
      if (!dev) return { error: "device required" };
      const sec = word(d.section) || "config";
      const hash = word(d.baseHash);
      if (!hash) return { error: "base hash required" };
      if (!d.text.trim()) return { error: "section text required" };
      return { edit: { kind: "replace-section", device: dev, section: sec, base_hash: hash, text: d.text } };
    }
    case "patch-stanza": {
      if (!dev) return { error: "device required" };
      const sec = word(d.section) || "config";
      const loaded = d.pathSteps !== null && stanzaPathText(d.pathSteps) === d.stanzaPath ? d.pathSteps : null;
      const path: PathStep[] = loaded ?? d.stanzaPath
        .split("/")
        .map((s) => s.trim())
        .filter(Boolean)
        .map((seg) => {
          const m = /^(.*)\[(\d+)\]$/.exec(seg);
          return m ? { key: m[1]!.trim(), index: Number(m[2]) } : { key: seg };
        });
      if (path.length === 0) return { error: "stanza path required (keys separated by /)" };
      if (d.patchOp !== "delete" && !d.text.trim()) return { error: "patch text required" };
      return {
        edit: {
          kind: "patch-stanza",
          device: dev,
          section: sec,
          path,
          op: d.patchOp,
          text: d.patchOp === "delete" ? null : d.text,
        },
      };
    }
    case "add-device": {
      if (!dev || hasSpace(dev)) return { error: "device required" };
      if (!d.text.trim()) return { error: "config text required" };
      return { edit: { kind: "add-device", device: dev, vendor: d.vendor, text: d.text } };
    }
  }
}

/**
 * The edits of a layer with the form edit in place: in `edits[slot]` for a
 * form bound to a slot, else after the last edit. A form bound to a slot, a
 * changed form and the form of an empty list must build. An unchanged form
 * with no slot after at least 1 edit is left out.
 */
export function assembleLayer(
  edits: readonly EditIn[],
  slot: number | null,
  form: EditDraft,
  touched: boolean,
): { edits: EditIn[] } | { error: string } {
  if (slot === null && !touched && edits.length > 0) return { edits: [...edits] };
  const built = buildEditIn(form);
  if ("error" in built) return built;
  if (slot === null) return { edits: [...edits, built.edit] };
  const out = [...edits];
  out[slot] = built.edit;
  return { edits: out };
}

/** A short display line for a staged `EditIn`. */
export function editSummary(e: EditIn): string {
  switch (e.kind) {
    case "state":
    case "semantic":
    case "macro":
      return e.text;
    case "merge-snippet":
      return `merge-snippet ${e.device}/${e.section}`;
    case "replace-section":
      return `replace-section ${e.device}/${e.section}`;
    case "patch-stanza":
      return `patch-stanza ${e.op} ${e.device}/${e.section} (${e.path.map((p) => p.key).join(" / ")})`;
    case "add-device":
      return `add-device ${e.device} (${e.vendor})`;
  }
}

/** A short kind label for a layer from its edit texts. */
export function layerKindLabel(edits: readonly string[]): string {
  if (edits.length === 0) return "Empty";
  const first = edits[0]!;
  if (first.startsWith("link-down ")) return "Link down";
  if (first.startsWith("device-down ")) return "Device down";
  if (first.startsWith("link-add ")) return "Link add";
  if (first.startsWith("link-override ")) return "Link MTU";
  if (first.startsWith("session-down ")) return "Session down";
  if (first.startsWith("session-up ")) return "Session up";
  if (first.startsWith("external-route ")) return "External route";
  if (first.startsWith("ospf-cost ")) return "OSPF cost";
  if (first.startsWith("drain-device ")) return "Drain device";
  if (first.startsWith("fail-selector ")) return "Fail selector";
  if (first.startsWith("merge-snippet ") || first.startsWith("replace-section ") || first.startsWith("patch-stanza ")) return "Config edit";
  if (first.startsWith("add-device ")) return "Add device";
  return "Layer";
}

/** Overlay markers derived from enabled layers for rendering on the Topology map. */
export interface TopologyOverlay {
  /** Downed `device -> Set<interface>` from `link-down` edits. */
  downPorts: Map<string, Set<string>>;
  /** Downed device pairs `a|b` (sorted) from `fail-selector links a,b`. */
  downDevicePairs: Set<string>;
  /** Downed or drained devices from `device-down`, `drain-device`, or `fail-selector devices`. */
  downDevices: Set<string>;
  /** Devices touched by any enabled edit (config, OSPF cost, session, external route, link override, etc.). */
  editedDevices: Set<string>;
}

/** Extracts topology overlay marks from the enabled layers of a what-if session. */
export function parseEditsOverlay(session: WhatIfSession | null): TopologyOverlay {
  const downPorts = new Map<string, Set<string>>();
  const downDevicePairs = new Set<string>();
  const downDevices = new Set<string>();
  const editedDevices = new Set<string>();
  if (!session) return { downPorts, downDevicePairs, downDevices, editedDevices };

  const addPort = (device: string, port: string) => {
    let s = downPorts.get(device);
    if (!s) {
      s = new Set();
      downPorts.set(device, s);
    }
    s.add(port);
    editedDevices.add(device);
  };

  const texts: string[] = [];
  for (const l of session.scenario.layers) {
    if (!l.enabled) continue;
    for (const e of l.edits) texts.push(e);
  }
  for (const p of session.scenario.previews ?? []) {
    if (session.scenario.layers.some((l) => l.layer === p.layer && l.enabled)) editedDevices.add(p.device);
  }

  for (const t of texts) {
    const parts = t.trim().split(/\s+/);
    const cmd = parts[0];
    if (cmd === "link-down" && parts[1]) {
      const i = parts[1].indexOf(":");
      if (i > 0) addPort(parts[1].slice(0, i), parts[1].slice(i + 1));
    } else if ((cmd === "device-down" || cmd === "drain-device") && parts[1]) {
      downDevices.add(parts[1]);
      editedDevices.add(parts[1]);
    } else if (cmd === "fail-selector" && parts[1] === "devices" && parts[2]) {
      for (const d of parts[2].split(",")) {
        if (d) {
          downDevices.add(d);
          editedDevices.add(d);
        }
      }
    } else if (cmd === "fail-selector" && parts[1] === "links" && parts[2]) {
      const [a, b] = parts[2].split(",");
      if (a && b) {
        const key = a <= b ? `${a}|${b}` : `${b}|${a}`;
        downDevicePairs.add(key);
        editedDevices.add(a);
        editedDevices.add(b);
      }
    } else if ((cmd === "ospf-cost" || cmd === "link-override") && parts[1]) {
      const i = parts[1].indexOf(":");
      if (i > 0) editedDevices.add(parts[1].slice(0, i));
    } else if (cmd === "link-add" && parts[1] && parts[2]) {
      for (const p of [parts[1], parts[2]]) {
        const i = p.indexOf(":");
        if (i > 0) editedDevices.add(p.slice(0, i));
      }
    } else if ((cmd === "session-down" || cmd === "session-up") && parts[2]) {
      editedDevices.add(parts[2]);
    } else if (cmd === "external-route" && parts[2]) {
      editedDevices.add(parts[2]);
    } else if ((cmd === "merge-snippet" || cmd === "replace-section" || cmd === "patch-stanza") && parts[1]) {
      const i = parts[1].indexOf("/");
      editedDevices.add(i > 0 ? parts[1].slice(0, i) : parts[1]);
    } else if (cmd === "add-device" && parts[1]) {
      editedDevices.add(parts[1]);
    }
  }

  return { downPorts, downDevicePairs, downDevices, editedDevices };
}

/** True when a physical pair between devices `a` and `b` with port pairs `links` is downed by `overlay`. */
export function isPairDown(
  overlay: TopologyOverlay | null | undefined,
  devA: string | null,
  devB: string | null,
  links: readonly { a: { port: string | null }; b: { port: string | null } }[],
): boolean {
  if (!overlay) return false;
  if (devA && overlay.downDevices.has(devA)) return true;
  if (devB && overlay.downDevices.has(devB)) return true;
  if (devA && devB) {
    const k = devA <= devB ? `${devA}|${devB}` : `${devB}|${devA}`;
    if (overlay.downDevicePairs.has(k)) return true;
  }
  const portsA = devA ? overlay.downPorts.get(devA) : undefined;
  const portsB = devB ? overlay.downPorts.get(devB) : undefined;
  if (!portsA && !portsB) return false;
  return links.some((l) => (l.a.port !== null && portsA?.has(l.a.port)) || (l.b.port !== null && portsB?.has(l.b.port)));
}

/** Totals computed from an impact report for summary counters and the proportional meter. */
export interface ImpactCounts {
  confirmedRoutes: number;
  confirmedSessions: number;
  confirmedConvergence: number;
  confirmedAssertions: number;
  confirmedSymmetry: number;
  resolvedUnhandled: number;
  confirmedTotal: number;
  regressions: number;
  uncertainCauses: number;
  uncertainRoutes: number;
  uncertainItems: number;
  unchangedDevices: number;
  unchangedVrfs: number;
}

export function impactCounts(report: ImpactOut | null): ImpactCounts {
  if (!report) {
    return {
      confirmedRoutes: 0,
      confirmedSessions: 0,
      confirmedConvergence: 0,
      confirmedAssertions: 0,
      confirmedSymmetry: 0,
      resolvedUnhandled: 0,
      confirmedTotal: 0,
      regressions: 0,
      uncertainCauses: 0,
      uncertainRoutes: 0,
      uncertainItems: 0,
      unchangedDevices: 0,
      unchangedVrfs: 0,
    };
  }
  const c = report.confirmed;
  const confirmedRoutes = c.routes_total;
  const confirmedSessions = c.sessions.length;
  const confirmedConvergence = c.convergence.length;
  const confirmedAssertions = c.assertions.length;
  const confirmedSymmetry = c.symmetry.length;
  const resolvedUnhandled = c.resolved_unhandled?.length ?? 0;
  const confirmedTotal = confirmedRoutes + confirmedSessions + confirmedConvergence + confirmedAssertions + confirmedSymmetry + resolvedUnhandled;
  const regressions =
    c.assertions.filter((a) => a.before === "pass" && a.after === "fail").length + c.symmetry.filter((s) => s.regression).length;
  let uncertainRoutes = 0;
  let uncertainItems = 0;
  for (const u of report.uncertain) {
    uncertainRoutes += u.routes_total;
    uncertainItems += u.routes_total + u.sessions.length + u.convergence.length + u.ports.length + u.unhandled.length + u.assertions.length + u.symmetry.length;
  }
  return {
    confirmedRoutes,
    confirmedSessions,
    confirmedConvergence,
    confirmedAssertions,
    confirmedSymmetry,
    resolvedUnhandled,
    confirmedTotal,
    regressions,
    uncertainCauses: report.uncertain.length,
    uncertainRoutes,
    uncertainItems,
    unchangedDevices: report.unchanged.devices.length,
    unchangedVrfs: report.unchanged.vrfs.length,
  };
}

export type ImpactBucket = "confirmed" | "uncertain" | "unchanged";
/** Store refreshes change base availability without changing the report inputs. */
export function impactKey(session: WhatIfSession | null, suites: readonly string[]): string | null {
  if (!session || enabledLayerCount(session) === 0) return null;
  const sc = session.scenario;
  return JSON.stringify([session.kind, sc.scenario, sc.revision, sc.base, sc.twin.id, suites]);
}

export type ImpactCategory = "routes" | "sessions" | "convergence" | "assertions" | "symmetry" | "coverage";

/** Filters a list of items by case-insensitive substring match against `fields`. */
export function filterByQuery<T>(items: readonly T[], query: string, fields: (item: T) => (string | null | undefined)[]): T[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...items];
  return items.filter((item) => fields(item).some((v) => v != null && v.toLowerCase().includes(q)));
}

/**
 * The `rsim impact` command of the session, or an empty string when the CLI
 * cannot evaluate it: a draft whose enabled edits are not all `link-down`.
 * A named scenario uses `--scenario`, and a draft uses one `--down` for each
 * enabled `link-down` edit.
 */
export function rsimCommand(session: WhatIfSession | null, suites: readonly string[] = []): string {
  if (!session) return "";
  const parts = ["rsim", "impact", "store:<data>"];
  if (session.kind === "named") {
    parts.push("--scenario", session.scenario.scenario, "--scenarios", "<scenarios>");
  } else {
    const edits = session.scenario.layers.filter((l) => l.enabled).flatMap((l) => l.edits);
    if (edits.length === 0) return "";
    for (const e of edits) {
      const m = /^link-down (\S+:\S+)$/.exec(e.trim());
      if (!m) return "";
      parts.push("--down", m[1]!);
    }
  }
  for (const s of suites) parts.push("--suite", s);
  return parts.join(" ");
}

/** Policy tables share the VRF of the main lookup. Keep other lookup IDs intact. */
export function routeTable(r: RouteChange): string {
  const root = r.device + "/";
  if (!r.function.startsWith(root)) return r.function;
  const lookup = r.function.slice(root.length);
  if (lookup === "route") return "main";
  return /^route-table-([0-9]+)$/.exec(lookup)?.[1] ?? r.function;
}

export function routeFields(r: RouteChange): string[] {
  return [r.device, r.vrf, r.function, `table ${routeTable(r)}`, r.prefix, r.change, routeSideText(r.before), routeSideText(r.after)];
}

/** Formats a route side for compact table cells. */
export function routeSideText(side: RouteChange["before"]): string {
  if (!side) return "none";
  if (side.unknown) return `unknown: ${side.unknown}`;
  const hops = side.next_hops.length > 0 ? side.next_hops.join(", ") : "";
  const route = hops ? `${side.kind} -> ${hops}` : side.kind;
  return side.selection ? `${route} (${side.selection})` : route;
}

/** Picks the first non-empty confirmed category of an impact report. */
export function defaultCategory(report: ImpactOut | null): ImpactCategory {
  if (!report) return "routes";
  const c = report.confirmed;
  if (c.assertions.length > 0) return "assertions";
  if (c.symmetry.length > 0) return "symmetry";
  if (c.routes.length > 0) return "routes";
  if (c.sessions.length > 0) return "sessions";
  if (c.convergence.length > 0) return "convergence";
  if (c.resolved_unhandled?.length) return "coverage";
  return "routes";
}

export type WhatIfTab = "impact" | "blast" | "sweep";

export interface BlastQueryDraft {
  unstated: "defaults" | "all";
  tcpFlags: string;
  sourceIp: string;
  destinationIp: string;
  transport: string;
  destinationPort: string;
  sourcePort: string;
  ingress: string;
  reply: boolean;
  limit: string;
  devices: string;
  links: string;
  members: string;
  unit: "logical" | "physical" | "both";
  depth: string;
  preview: boolean;
}

export function emptyBlastDraft(): BlastQueryDraft {
  return {
    unstated: "defaults",
    tcpFlags: "",
    sourceIp: "",
    destinationIp: "",
    transport: "",
    destinationPort: "",
    sourcePort: "",
    ingress: "",
    reply: true,
    limit: "",
    devices: "",
    links: "",
    members: "",
    unit: "logical",
    depth: "1",
    preview: false,
  };
}

/** Validates and builds the JSON request body for `blast-radius` or `sweep`. */
export function buildBlastQueryBody(
  d: BlastQueryDraft,
  mode: "blast" | "sweep",
): { body: Record<string, unknown> } | { error: string } {
  const src = d.sourceIp.trim();
  const dst = d.destinationIp.trim();
  if (!src && !dst) return { error: "source or destination address required" };
  const body: Record<string, unknown> = {};
  if (src) body["source.ip"] = src;
  if (dst) body["destination.ip"] = dst;
  const transport = d.transport.trim();
  if (transport) body["network.transport"] = transport;
  body.unstated = d.unstated;
  if (transport === "tcp") {
    const flags = traceFields({ "network.transport": transport, unstated: d.unstated, tcp_flags: d.tcpFlags.trim() }).tcp_flags;
    if (flags) {
      const error = checkIn("set", "tcp_flags", flags);
      if (error) return { error };
      body.tcp_flags = flags;
    }
  }
  if (d.destinationPort.trim()) body["destination.port"] = d.destinationPort.trim();
  if (d.sourcePort.trim()) body["source.port"] = d.sourcePort.trim();
  const ing = d.ingress.trim();
  if (ing) {
    const slash = ing.indexOf("/");
    if (slash <= 0 || slash === ing.length - 1) return { error: "ingress must be <device>/<interface>" };
    body["ingress"] = ing;
  }
  if (!d.reply) body["reply"] = false;
  if (d.limit.trim()) {
    const n = Number(d.limit.trim());
    if (!Number.isInteger(n) || n < 1) return { error: "limit must be a positive integer" };
    body["limit"] = n;
  }
  if (mode === "sweep") {
    const devices = d.devices
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    if (devices.length > 0) body["devices"] = devices;
    const links = sweepLinks(d.links);
    if (!links) return { error: "links must be <device>:<interface>" };
    if (links.length > 0) body["links"] = links;
    const depth = Number(d.depth);
    if (!Number.isSafeInteger(depth) || depth < 1) return { error: "depth must be a positive integer" };
    if (depth !== 1) body["depth"] = depth;
    if (d.unit !== "logical") body["unit"] = d.unit;
    if (d.preview) body["preview"] = true;
    if (d.members.trim()) {
      const m = Number(d.members.trim());
      if (!Number.isInteger(m) || m < 1) return { error: "members must be a positive integer" };
      body["members"] = m;
    }
  }
  return { body };
}

/** Keep JSON quoting in the target sent to the layer parser. */
function sweepLinks(input: string): string[] | null {
  const links: string[] = [];
  let quoted = false;
  let start = 0;
  let colon = -1;
  const valid = (field: string) => {
    if (!field.includes('"')) return !!field.trim();
    try {
      const name: unknown = JSON.parse(field);
      return typeof name === "string" && !!name.trim() && !/[\u0000-\u001f\u007f]/.test(name);
    } catch {
      return false;
    }
  };
  for (let i = 0; i <= input.length; i++) {
    const ch = input[i];
    if (quoted && ch === "\\") i++;
    else if (ch === '"') quoted = !quoted;
    else if (!quoted && ch === ":" && colon < 0) colon = i;
    else if (!quoted && (ch === "," || i === input.length)) {
      const link = input.slice(start, i).trim();
      if (link) {
        if (colon < 0 || !valid(input.slice(start, colon)) || !valid(input.slice(colon + 1, i))) return null;
        links.push(link);
      }
      start = i + 1;
      colon = -1;
    }
  }
  return quoted ? null : links;
}

/** Full-domain values of unconstrained packet header fields. */
const FULL_DOMAINS: Record<string, readonly string[]> = {
  "source.mac": ["00:00:00:00:00:00-ff:ff:ff:ff:ff:ff"],
  "destination.mac": ["00:00:00:00:00:00-ff:ff:ff:ff:ff:ff"],
  "network.vlan.id": ["0-4095"],
  l2_priority: ["0-7"],
  mpls_tc: ["0-7"],
  dscp: ["0-63"],
  ecn: ["0-3"],
  fragment: ["unfragmented-later"],
  "source.port": ["0-65535"],
  "destination.port": ["0-65535"],
  tcp_flags: [ANY_FLAGS],
  icmp_type: ["0-255"],
  icmp_code: ["0-255"],
  "network.transport": ["0-255"],
  "source.ip": ["0.0.0.0/0", "::/0"],
  "destination.ip": ["0.0.0.0/0", "::/0"],
};

function isUnconstrained(field: string, value: string): boolean {
  if (value === "unknown" || value === "absent") return true;
  const domains = FULL_DOMAINS[field];
  if (!domains) return false;
  return value.split(" or ").every((p) => p === "absent" || domains.includes(p));
}

/** Constrained key-value header fields of a `PacketSetJson`. */
export function packetSetFields(ps: PacketSetJson): [string, string][] {
  const paired = pairedFields(ps);
  if (paired) return partFields({ members: [] }, ps).filter(([k, v]) => !isUnconstrained(k, v));
  return [...headerValues(ps)].filter(([k, v]) => !isUnconstrained(k, v));
}

/** One-line description of a `PacketSetJson`. */
export function packetSetSummary(ps: PacketSetJson): string {
  if (!ps.members || ps.members.length === 0) return "empty";
  const entries = packetSetFields(ps);
  if (entries.length === 0) return "any";
  return entries.map(([k, v]) => `${k}=${v}`).join(", ");
}

/** One-line description of the fields in which `ps` differs from `compared`. */
export function packetSetDiffSummary(compared: PacketSetJson, ps: PacketSetJson): string {
  if (!ps.members || ps.members.length === 0) return "empty";
  const diff = partFields(compared, ps);
  if (diff.length === 0) return packetSetSummary(ps);
  return diff.map(([k, v]) => `${k}=${v}`).join(", ");
}

/** The verdict kind of a `SummaryResultJson`, or its result kind. */
export function summaryResultKind(r: SummaryResultJson | null | undefined): string {
  if (!r) return "none";
  return r.verdict?.kind ?? r.verdict_kind ?? r.kind;
}

/** Human-readable text of a `SummaryResultJson`. */
export function summaryResultText(r: SummaryResultJson | null | undefined): string {
  if (!r) return "none";
  if (r.verdict) {
    const v = r.verdict;
    if (v.kind === "deliver") {
      const target = v.destination?.endpoint ?? v.destination?.device ?? "";
      return target ? `deliver ${target}` : "deliver";
    }
    if (v.kind === "exit") {
      return v.reason?.detail ? `exit ${v.reason.detail}` : "exit";
    }
    if (v.reason?.detail) return `${v.kind} (${v.reason.detail})`;
    return v.kind;
  }
  if (r.verdict_kind) return r.verdict_kind;
  if (r.verdict_kinds?.length) return r.verdict_kinds.join(" or ");
  return r.kind === "depends_on_path" ? "depends on path" : r.kind;
}

const IMPACT_ORDER: readonly ImpactKind[] = ["broken", "unverified", "rerouted", "recovered", "reason_changed", "evidence_changed", "changed"];

function impactRank(kind: ImpactKind): number {
  const i = IMPACT_ORDER.indexOf(kind);
  return i >= 0 ? i : IMPACT_ORDER.length;
}

function isPositiveVerdict(kind: string): boolean {
  return kind === "deliver" || kind === "exit";
}

function isFailureVerdict(kind: string): boolean {
  return kind === "drop" || kind === "blackhole" || kind === "loop" || kind === "ttl_exceeded";
}

function isUnknownVerdict(kind: string): boolean {
  return kind === "unknown" || kind === "depends_on_path";
}

/** Classifies a verdict transition into a blast-radius impact severity. */
export function impactKindOf(before: string, after: string): ImpactKind {
  if (isPositiveVerdict(before)) {
    if (isFailureVerdict(after)) return "broken";
    if (isUnknownVerdict(after)) return "unverified";
    return "changed";
  }
  if (after === "deliver" && (isFailureVerdict(before) || before === "unknown" || before === "none")) return "recovered";
  return "changed";
}

/** One transition group of `ResultChange` rows sharing before and after verdict kinds. */
export interface GroupedResultChange {
  key: string;
  beforeKind: string;
  afterKind: string;
  beforeText: string;
  afterText: string;
  impact: ImpactKind;
  items: ResultChange[];
  packetsSummary: string;
}

/** Groups `ResultChange` rows by verdict transition, ordered by impact severity. */
export function groupResultChanges(compared: PacketSetJson, changed: readonly ResultChange[]): GroupedResultChange[] {
  const buckets = new Map<string, {impact: ImpactKind; items: ResultChange[]}>();
  for (const item of changed) {
    const bk = summaryResultKind(item.before);
    const ak = summaryResultKind(item.after);
    const b = item.before?.verdict?.reason;
    const a = item.after?.verdict?.reason;
    const impact = bk === ak && (b?.code !== a?.code || b?.detail !== a?.detail)
      ? "reason_changed" : impactKindOf(bk, ak);
    const key = `${bk}\0${ak}\0${impact}`;
    const bucket = buckets.get(key);
    if (bucket) bucket.items.push(item);
    else buckets.set(key, {impact, items: [item]});
  }
  const out: GroupedResultChange[] = [];
  for (const [key, {impact, items}] of buckets) {
    const first = items[0]!;
    const beforeKind = summaryResultKind(first.before);
    const afterKind = summaryResultKind(first.after);
    const beforeTexts = new Set(items.map((r) => summaryResultText(r.before)));
    const afterTexts = new Set(items.map((r) => summaryResultText(r.after)));
    const beforeText = beforeTexts.size === 1 ? summaryResultText(first.before) : beforeKind === "depends_on_path" ? "depends on path" : beforeKind;
    const afterText = afterTexts.size === 1 ? summaryResultText(first.after) : afterKind === "depends_on_path" ? "depends on path" : afterKind;
    const packetsSummary = items.length === 1 ? packetSetDiffSummary(compared, first.packets) : `${items.length} packet sets`;
    out.push({
      key,
      beforeKind,
      afterKind,
      beforeText,
      afterText,
      impact,
      items,
      packetsSummary,
    });
  }
  out.sort((a, b) => {
    const rankDiff = impactRank(a.impact) - impactRank(b.impact);
    if (rankDiff !== 0) return rankDiff;
    if (b.items.length !== a.items.length) return b.items.length - a.items.length;
    if (a.beforeKind !== b.beforeKind) return a.beforeKind.localeCompare(b.beforeKind);
    return a.afterKind.localeCompare(b.afterKind);
  });
  return out;
}

export interface CauseSummaryStats {
  total: number;
  broken: number;
  unverified: number;
  rerouted: number;
  reason_changed: number;
  evidence_changed: number;
  recovered: number;
  changed: number;
}

/** Counts grouped blast causes by impact severity. */
export function causeSummaryStats(causes: readonly BlastCause[]): CauseSummaryStats {
  const stats: CauseSummaryStats = { total: causes.length, broken: 0, unverified: 0, rerouted: 0, recovered: 0, reason_changed: 0, evidence_changed: 0, changed: 0 };
  for (const c of causes) stats[c.impact] += 1;
  return stats;
}

export type PathChangeFilter = "all" | "changed" | "added" | "removed";

/** Filters raw path changes by change kind and substring query. */
export function filterPathChanges(paths: readonly PathChange[], changeFilter: PathChangeFilter, query: string): PathChange[] {
  const byKind = changeFilter === "all" ? paths : paths.filter((p) => p.change === changeFilter);
  return filterByQuery(byKind, query, (p) => [
    p.change,
    String(p.path.index),
    p.change === "removed" ? p.path.verdict.kind : p.before ? p.before.verdict.kind : "none",
    p.change === "removed" ? "none" : p.path.verdict.kind,
    p.path.devices.join(" "),
    p.before?.devices.join(" "),
    p.path.step?.device,
    p.path.step?.function,
    p.path.step?.reason.detail,
    p.path.verdict.reason?.detail,
    p.before?.verdict.reason?.detail,
  ]);
}

/** JSON v2 uses zero for both an empty result and an interrupted comparison. */
export function causeCount(report: BlastRadiusOut): number | null {
  return report.incomplete?.includes("forwarding causes") ? null : report.causes_total;
}

export function isSymmetryIrrelevant(sym: SymmetryDiff): boolean {
  return !sym.incomplete?.length && sym.before === "not delivered" && sym.after === "not delivered"
    && sym.regressions_total === 0 && sym.regressions.length === 0;
}

type ScenarioView = NonNullable<SweepOut["scenario_view"]>;

/** Enabled edits can be identical across saved revisions. */
export function matchesScenarioView(sc: ScenarioOut, view: ScenarioView | null | undefined): boolean {
  if (!view || view.scenario !== sc.scenario || view.revision !== sc.revision || view.origin !== (sc.origin ?? "workspace")) return false;
  const disabled = sc.layers.filter((layer) => !layer.enabled);
  return view.layers_total === sc.layers.length && disabled.length === view.disabled_layers.length
    && disabled.every((layer, i) => layer.layer === view.disabled_layers[i]);
}

export function scenarioViewLabel(view: ScenarioView): string {
  const disabled = view.disabled_layers.length ? `, disabled layers ${view.disabled_layers.join(", ")}` : "";
  return `${originLabel(view)} ${view.scenario} ${view.revision}${disabled}`;
}

export interface SweepCounts {
  changed: number;
  same: number;
  refused: number;
  regressions: number;
}

/** Aggregates member results and symmetry regressions of a sweep. */
export function sweepCounts(out: SweepOut | null): SweepCounts {
  if (!out) return { changed: 0, same: 0, refused: 0, regressions: 0 };
  let changed = 0;
  let same = 0;
  let refused = 0;
  let regressions = 0;
  for (const m of out.members) {
    if (m.result === "changed") changed += 1;
    else if (m.result === "same") same += 1;
    else if (m.result === "refused") refused += 1;
    regressions += m.symmetry?.regressions_total ?? 0;
  }
  return { changed, same, refused, regressions };
}
