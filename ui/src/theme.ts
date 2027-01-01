// The theme: the colour, type and size tokens of the UI, and the user
// preferences that select among them. Each widget takes its colours and
// sizes from here, through the CSS custom properties that `applyTheme` sets
// or through the numbers that the drawings read.

export type Scheme = "light" | "dark" | "darcula" | "mono";
export type ThemePref = Scheme | "system";
export type ColourPref = "standard" | "blue-orange";
export type RowHeight = 24 | 28 | 32;

export const SCHEMES: readonly Scheme[] = ["light", "dark", "darcula", "mono"];
export const THEMES: readonly ThemePref[] = [...SCHEMES, "system"];
export const ROW_HEIGHTS: readonly RowHeight[] = [24, 28, 32];

/** The colour tokens of each scheme. */
export const COLOURS = {
  light: {
    ground: "#F4F5F8",
    surface: "#FFFFFF",
    raise: "#F8F9FB",
    selected: "#EEF3FF",
    rule: "#E3E6EB",
    control: "#858E9C",
    ink: "#15191F",
    "ink-muted": "#5B6472",
    forward: "#006C78",
    reply: "#6B3FB0",
    parameter: "#7A5A00",
    deliver: "#2F6B00",
    drop: "#B3261E",
    "deliver-alt": "#1F5FAE",
    "drop-alt": "#96400A",
    action: "#2F5BEA",
    "on-action": "#FFFFFF",
    "action-ink": "#2A52D6",
    rail: "#101828",
    "rail-ink": "#FFFFFF",
    tunnel: "#A6246E",
  },
  dark: {
    ground: "#0F1318",
    surface: "#161B22",
    raise: "#1D242D",
    selected: "#1E2B4A",
    rule: "#2A323D",
    control: "#6E7987",
    ink: "#E8ECF0",
    "ink-muted": "#9AA4B0",
    forward: "#5FD0D8",
    reply: "#C9A0F5",
    parameter: "#F0CE4E",
    deliver: "#B9E36A",
    drop: "#FF8D75",
    "deliver-alt": "#7DB4EE",
    "drop-alt": "#F2A65A",
    action: "#3565E0",
    "on-action": "#FFFFFF",
    "action-ink": "#8FB4FF",
    rail: "#0A0E13",
    "rail-ink": "#FFFFFF",
    tunnel: "#F28BC8",
  },
  darcula: {
    ground: "#1E1F22",
    surface: "#2B2D30",
    raise: "#35373B",
    selected: "#27374F",
    rule: "#43454A",
    control: "#8B9095",
    ink: "#D5D8DD",
    "ink-muted": "#A9ADB2",
    forward: "#8AC0E8",
    reply: "#C7ACE2",
    parameter: "#FFC66D",
    deliver: "#A9C766",
    drop: "#FF9C97",
    "deliver-alt": "#8CC4F2",
    "drop-alt": "#F2AC66",
    action: "#365880",
    "on-action": "#FFFFFF",
    "action-ink": "#92BFEC",
    rail: "#232425",
    "rail-ink": "#FFFFFF",
    tunnel: "#F0A0CF",
  },
  mono: {
    ground: "#F5F5F5",
    surface: "#FFFFFF",
    raise: "#FAFAFA",
    selected: "#E6E6E6",
    rule: "#DDDDDD",
    control: "#878787",
    ink: "#111111",
    "ink-muted": "#595959",
    forward: "#111111",
    reply: "#606060",
    parameter: "#111111",
    deliver: "#111111",
    drop: "#111111",
    "deliver-alt": "#111111",
    "drop-alt": "#111111",
    action: "#111111",
    "on-action": "#FFFFFF",
    "action-ink": "#111111",
    rail: "#111111",
    "rail-ink": "#FFFFFF",
    tunnel: "#111111",
  },
} as const;

export type ColourToken = keyof (typeof COLOURS)["light"];

/** The schemes with a dark ground. */
const DARK: ReadonlySet<Scheme> = new Set<Scheme>(["dark", "darcula"]);

const SANS = "Inter, system-ui, sans-serif";
const MONO = '"JetBrains Mono", ui-monospace, monospace';

/** The type styles: family, size, line height, weight and letter spacing. */
export const TYPE = {
  title: { family: SANS, size: 18, line: 24, weight: 600, spacing: "normal" },
  section: { family: SANS, size: 13, line: 16, weight: 600, spacing: "normal" },
  wordmark: { family: SANS, size: 11, line: 16, weight: 700, spacing: "0.1em" },
  body: { family: SANS, size: 12, line: 16, weight: 400, spacing: "normal" },
  label: { family: SANS, size: 11, line: 16, weight: 400, spacing: "normal" },
  value: { family: MONO, size: 11, line: 16, weight: 400, spacing: "normal" },
  "value-changed": { family: MONO, size: 11, line: 16, weight: 600, spacing: "normal" },
  query: { family: MONO, size: 12, line: 16, weight: 500, spacing: "normal" },
  index: { family: MONO, size: 10, line: 16, weight: 400, spacing: "normal" },
} as const;

export type TypeStyle = keyof typeof TYPE;

/** The sizes in px. */
export const SIZE = {
  // Frame and controls
  topBar: 48,
  topBarDivider: 20,
  margin: 16,
  pageTop: 12,
  cardGap: 12,
  cardPad: 12,
  cardRadius: 8,
  panel: 408,
  dialog: 1120,
  button: 28,
  buttonRadius: 6,
  buttonPad: 10,
  input: 28,
  inputPanel: 28,
  inputRadius: 6,
  inputPad: 8,
  buttonGap: 4,
  groupGap: 8,
  icon: 16,
  iconSmall: 12,
  iconStroke: 1.5,
  targetMin: 24,
  chip: 26,
  chipButton: 24,
  pill: 18,
  pillRadius: 9,
  pillPad: 8,
  tabLine: 2,
  factGap: 24,
  account: 24,
  accountRadius: 12,
  hairline: 1,
  hatchPitch: 5,
  hatchLine: 1,
  hatchMark: 22,
  hatchSquare: 12,
  markGap: 6,
  selectedBar: 3,
  focusRing: 2,
  focusOffset: 2,
  topBarPad: 12,
  topBarGap: 16,
  resultPad: 12,
  lineGap: 6,
  menu: 420,
  menuMin: 200,
  /** The least width of the snapshot control, which fits the time with a hatch mark. */
  snapshotControl: 312,
  dash: 2,
  // Trace
  lane: 44,
  /** The advance of a character of the type `index`, rounded up. */
  indexChar: 6,
  pathLine: 3,
  endSquare: 9,
  deviceSquare: 12,
  ring: 3.75,
  ringStroke: 2.5,
  queryBarGap: 12,
  colStep: 32,
  colFunction: 152,
  colFunctionMax: 248,
  colReason: 200,
  colRewrite: 160,
  colSource: 128,
  /** The advance of a character of the type `value`. */
  valueChar: 6.6,
  outcomeIcon: 16,
  outcomeDir: 48,
  stripNode: 12,
  stripLine: 2,
  stripLineMin: 24,
  stripGap: 12,
  listMax: 320,
  pickerList: 320,
  pickName: 160,
  pickAddress: 136,
  cellPad: 10,
  factLabel: 128,
  codeNumber: 40,
  // Tables
  tablesList: 184,
  tablesHead: 28,
  tablesPanelList: 240,
  tablesFilterInput: 240,
  // Inventory
  invMark: 16,
  invCycle: 120,
  invSerial: 160,
  invGroupAction: 152,
  invFilter: 240,
  invSettingLabel: 128,
  invNumber: 128,
  invSeenProtocol: 72,
  invSeenAction: 216,
  invIgnoredAction: 136,
  // Coverage
  covPathCount: 72,
  // Sign-in, tokens and admin
  authCard: 400,
  authPad: 24,
  authGap: 16,
  authMark: 36,
  authButton: 34,
  authGrid: 28,
  tokenDays: 96,
  tokenName: 160,
  tokenScopes: 250,
  tokenTables: 160,
  tokenTime: 144,
  tokenState: 76,
  adminName: 152,
  adminSmall: 96,
  adminMedium: 144,
  adminWide: 240,
  adminField: 280,
  adminTextarea: 96,
  // Topology
  mapCard: 160,
  mapCardMax: 224,
  mapCardHeight: 52,
  mapBandPad: 14,
  mapBandLabel: 104,
  mapColGap: 72,
  mapRowGap: 72,
  mapStackGap: 16,
  mapMargin: 48,
  mapTrack: 4,
  mapTextMin: 9,
  mapHit: 6,
  mapCardPad: 10,
  mapCardLine: 14,
  mapCardMidSize: 13,
  mapGlyph: 14,
  mapGlyphGap: 7,
  mapStateMark: 8,
  mapGridStep: 24,
  mapGridDotSize: 1,
  mapTierRail: 84,
  mapTierPad: 6,
  mapMinimapW: 184,
  mapMinimapH: 112,
  mapMinimapPad: 8,
  mapPeekMin: 188,
  mapPeekMax: 272,
  mapZoomReadout: 48,
  mapTag: 18,
  mapTagPad: 4,
  mapTagGap: 4,
  mapTagRadius: 4,
  mapRing: 4,
  mapPanStep: 64,
  mapDrag: 4,
  mapPanelList: 264,
  mapFactLabel: 92,
  mapLinkRow: 48,
  mapLine: 1,
  mapPathLine: 2,
  mapDash: 6,
  mapDeviceField: 200,
  mapHalo: 3,
  prefsDialog: 560,
  swatch: 44,
  swatchValue: 72,
  swatchReset: 64,
  // What-If
  whatifSidebar: 304,
  whatifBar: 40,
  whatifMeter: 4,
  whatifTextarea: 112,
  whatifFilter: 220,
  whatifName: 180,
  whatifFieldMin: 152,
} as const;

/** The font weights of the controls: a button, a column head and a strong word. */
export const WEIGHT = { regular: 400, control: 500, strong: 600 } as const;

/** The share of a colour in its tint on `surface`. */
export const TINT_SHARE = "14%";

/** The share of `drop` in the border of a destructive button. */
export const DANGER_LINE_SHARE = "40%";

/** The time of an open, a close and a change of state. */
export const MOTION = "120ms";

/** The time that a toast shows, in ms. */
export const TOAST_TIME = 4_000;

/** The share of `rail` in the scrim behind a dialog. */
export const SCRIM_SHARE = "40%";

/** The share of `ink` in the ground of the primary button under the pointer. */
export const HOVER_SHARE = "14%";

/** The colours that have a tint. */
const TINTED: readonly ColourToken[] = ["forward", "reply", "parameter", "deliver", "drop", "action", "ink"];

/** The shadow of a card, of a panel, and of a menu and a toast. */
const SHADOWS = {
  card: "0 1px 2px rgba(16, 24, 40, 0.05)",
  panel: "0 4px 12px rgba(16, 24, 40, 0.08)",
  menu: "0 12px 32px rgba(16, 24, 40, 0.18)",
} as const;

/** A group of the colours of the topology map. */
export type MapColourGroup = "Lines" | "Cards" | "Labels" | "Map";
export const MAP_COLOUR_GROUPS: readonly MapColourGroup[] = ["Lines", "Cards", "Labels", "Map"];

/** The colours of the topology map, each with its id, its name, its group and the colour token of its default. */
export const MAP_COLOURS = [
  { id: "link", name: "Physical link", group: "Lines", token: "control" },
  { id: "link-outside", name: "Link to a card outside the twin", group: "Lines", token: "control" },
  { id: "tunnel", name: "Overlay tunnel", group: "Lines", token: "tunnel" },
  { id: "session-up", name: "Underlay up", group: "Lines", token: "deliver" },
  { id: "session-down", name: "Underlay down", group: "Lines", token: "drop" },
  { id: "session-unknown", name: "Underlay unknown", group: "Lines", token: "ink-muted" },
  { id: "line-below", name: "Lines below", group: "Lines", token: "rule" },
  { id: "line-selected", name: "Selected lines", group: "Lines", token: "action-ink" },
  { id: "path", name: "Query path", group: "Lines", token: "forward" },
  { id: "whatif-link-down", name: "What-If link down", group: "Lines", token: "parameter" },
  { id: "card-border", name: "Card border", group: "Cards", token: "control" },
  { id: "card-fill", name: "Card fill", group: "Cards", token: "surface" },
  { id: "card-name", name: "Card name", group: "Cards", token: "ink" },
  { id: "card-sub", name: "Card second line", group: "Cards", token: "ink-muted" },
  { id: "card-hover", name: "Card under the pointer", group: "Cards", token: "selected" },
  { id: "quiet-border", name: "Quiet card border", group: "Cards", token: "rule" },
  { id: "quiet-text", name: "Quiet card text", group: "Cards", token: "ink-muted" },
  { id: "outside-border", name: "Card outside the twin", group: "Cards", token: "ink-muted" },
  { id: "hatch", name: "Hatch", group: "Cards", token: "ink-muted" },
  { id: "path-card", name: "Card of the query path", group: "Cards", token: "forward" },
  { id: "end-deliver", name: "End of a delivered path", group: "Cards", token: "deliver" },
  { id: "end-drop", name: "End of a dropped path", group: "Cards", token: "drop" },
  { id: "end-exit", name: "End of a path that exits", group: "Cards", token: "ink" },
  { id: "end-unknown", name: "End of a path of an unknown outcome", group: "Cards", token: "ink-muted" },
  { id: "whatif-edited", name: "What-If edited device", group: "Cards", token: "parameter" },
  { id: "whatif-device-down", name: "What-If device down", group: "Cards", token: "drop" },
  { id: "ring", name: "Selection ring", group: "Cards", token: "action-ink" },
  { id: "focus", name: "Focus ring", group: "Cards", token: "action-ink" },
  { id: "label-text", name: "Label text", group: "Labels", token: "ink" },
  { id: "label-fill", name: "Label fill", group: "Labels", token: "surface" },
  { id: "label-border", name: "Label border", group: "Labels", token: "control" },
  { id: "count-fill", name: "Count label fill", group: "Labels", token: "raise" },
  { id: "speed-text", name: "Link speed text", group: "Labels", token: "ink-muted" },
  { id: "speed-border", name: "Link speed border", group: "Labels", token: "rule" },
  { id: "state-tag", name: "State tag", group: "Labels", token: "drop" },
  { id: "whatif-tag", name: "What-If down tag", group: "Labels", token: "parameter" },
  { id: "ground", name: "Map ground", group: "Map", token: "surface" },
  { id: "band-fill", name: "Band fill", group: "Map", token: "raise" },
  { id: "band-border", name: "Band border", group: "Map", token: "rule" },
  { id: "band-label", name: "Band label", group: "Map", token: "ink-muted" },
] as const satisfies readonly { id: string; name: string; group: MapColourGroup; token: ColourToken }[];

export type MapColourId = (typeof MAP_COLOURS)[number]["id"];

/** The map colours that a person changed, as `#rrggbb`. */
export type MapColourSet = Partial<Record<MapColourId, string>>;

/** The map colours with a tint, and the map colour of the ground of the tint. */
const MAP_TINTS: readonly (readonly [MapColourId, MapColourId])[] = [
  ["end-deliver", "card-fill"],
  ["end-drop", "card-fill"],
  ["state-tag", "label-fill"],
  ["whatif-tag", "label-fill"],
];

/** The CSS custom property of a map colour. */
export const mapColourProperty = (id: MapColourId) => `--map-colour-${id}`;

export interface Prefs {
  theme: ThemePref;
  colours: ColourPref;
  row: RowHeight;
  /** The changed map colours of each scheme. A scheme with no changed colour has no entry, and the key is absent when no scheme has one. */
  map?: Partial<Record<Scheme, MapColourSet>>;
}

export const DEFAULT_PREFS: Prefs = { theme: "system", colours: "standard", row: 24 };

const STORE_KEY = "rsim.prefs.v2";
/** The key of the preferences that the page saved at each load: its theme and colours stay, and its row height is the default. */
const OLD_KEY = "rsim.prefs";

/** The preferences of the store, each value that the store does not hold as its default. */
export function prefsOf(p: Partial<Prefs>): Prefs {
  const out: Prefs = {
    theme: THEMES.includes(p.theme as ThemePref) ? (p.theme as ThemePref) : DEFAULT_PREFS.theme,
    colours: p.colours === "blue-orange" ? "blue-orange" : "standard",
    row: ROW_HEIGHTS.includes(p.row as RowHeight) ? (p.row as RowHeight) : DEFAULT_PREFS.row,
  };
  const map = mapSetsOf(p.map);
  if (map) out.map = map;
  return out;
}

const HEX = /^#[0-9a-f]{6}$/;

/** The changed map colours of a stored value in lower case. It keeps the schemes, the ids and the `#rrggbb` values that the UI has, and gives undefined with none. */
function mapSetsOf(v: unknown): Prefs["map"] {
  if (typeof v !== "object" || v === null) return undefined;
  const out: NonNullable<Prefs["map"]> = {};
  for (const s of SCHEMES) {
    const stored = (v as Record<string, unknown>)[s];
    if (typeof stored !== "object" || stored === null) continue;
    const set: MapColourSet = {};
    for (const { id } of MAP_COLOURS) {
      const c = (stored as Record<string, unknown>)[id];
      if (typeof c === "string" && HEX.test(c.toLowerCase())) set[id] = c.toLowerCase();
    }
    if (Object.keys(set).length > 0) out[s] = set;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** The default of a map colour in a scheme as `#rrggbb`. It is the value of its token, or the second colour of `deliver` and of `drop` with the colours blue and orange. */
export function mapColourDefault(s: Scheme, colours: ColourPref, id: MapColourId): string {
  const token: ColourToken = MAP_COLOURS.find((m) => m.id === id)!.token;
  const alt = colours === "blue-orange" && (token === "deliver" || token === "drop") ? (`${token}-alt` as const) : token;
  return COLOURS[s][alt].toLowerCase();
}

/** The colour that the person set for a map colour of a scheme, else the default. */
export function mapColourValue(s: Scheme, p: Prefs, id: MapColourId): string {
  return p.map?.[s]?.[id] ?? mapColourDefault(s, p.colours, id);
}

/** The preferences with a map colour of a scheme set to `#rrggbb`, or with null set to its default. */
export function withMapColour(p: Prefs, s: Scheme, id: MapColourId, value: string | null): Prefs {
  const set: MapColourSet = { ...p.map?.[s] };
  if (value === null) delete set[id];
  else set[id] = value;
  return prefsOf({ ...p, map: { ...p.map, [s]: set } });
}

/** The preferences with each map colour of a scheme set to its default. */
export function withoutMapColours(p: Prefs, s: Scheme): Prefs {
  return prefsOf({ ...p, map: { ...p.map, [s]: {} } });
}

export function loadPrefs(): Prefs {
  try {
    const saved = localStorage.getItem(STORE_KEY);
    if (saved !== null) return prefsOf(JSON.parse(saved) as Partial<Prefs>);
    const old = JSON.parse(localStorage.getItem(OLD_KEY) ?? "{}") as Partial<Prefs>;
    return prefsOf({ theme: old.theme, colours: old.colours });
  } catch {
    return DEFAULT_PREFS;
  }
}

export function savePrefs(p: Prefs): void {
  try {
    localStorage.setItem(STORE_KEY, JSON.stringify(p));
  } catch {
    // The preferences then last for this page only.
  }
}

export function scheme(pref: ThemePref): Scheme {
  if (pref !== "system") return pref;
  return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

/** The CSS custom properties of a scheme and the preferences. */
export function properties(s: Scheme, p: Prefs): Record<string, string> {
  const c = COLOURS[s];
  const dark = DARK.has(s);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(c)) out[`--${k}`] = v;
  if (p.colours === "blue-orange") {
    out["--deliver"] = c["deliver-alt"];
    out["--drop"] = c["drop-alt"];
  }
  for (const [name, t] of Object.entries(TYPE)) {
    out[`--${name}-family`] = t.family;
    out[`--${name}-size`] = `${t.size}px`;
    out[`--${name}-line`] = `${t.line}px`;
    out[`--${name}-weight`] = String(t.weight);
    if (t.spacing !== "normal") out[`--${name}-spacing`] = t.spacing;
  }
  for (const [k, v] of Object.entries(SIZE)) {
    if (typeof v === "number") out[`--${kebab(k)}`] = `${v}px`;
  }
  for (const k of TINTED) out[`--${k}-tint`] = `color-mix(in srgb, var(--${k}) ${TINT_SHARE}, var(--surface))`;
  const set = p.map?.[s] ?? {};
  for (const m of MAP_COLOURS) out[mapColourProperty(m.id)] = set[m.id] ?? `var(--${m.token})`;
  for (const [k, ground] of MAP_TINTS) {
    out[`${mapColourProperty(k)}-tint`] = `color-mix(in srgb, var(${mapColourProperty(k)}) ${TINT_SHARE}, var(${mapColourProperty(ground)}))`;
  }
  for (const [k, v] of Object.entries(WEIGHT)) out[`--weight-${k}`] = String(v);
  out["--action-hover"] = `color-mix(in srgb, var(--ink) ${HOVER_SHARE}, var(--action))`;
  out["--scrim"] = `color-mix(in srgb, var(--rail) ${SCRIM_SHARE}, transparent)`;
  out["--danger-line"] = `color-mix(in srgb, var(--drop) ${DANGER_LINE_SHARE}, var(--surface))`;
  out["--auth-grid-dot"] = `color-mix(in srgb, var(--control) 28%, transparent)`;
  out["--auth-glow"] = `color-mix(in srgb, var(--action) 9%, transparent)`;
  out["--map-grid-dot"] = `color-mix(in srgb, var(--map-colour-band-border) 62%, transparent)`;
  out["--map-rail-bg"] = `color-mix(in srgb, var(--surface) 88%, transparent)`;
  out["--map-minimap-view"] = `color-mix(in srgb, var(--action) 14%, transparent)`;
  for (const [k, v] of Object.entries(SHADOWS)) out[`--shadow-${k}`] = v;
  out["--motion"] = MOTION;
  out["--row"] = `${p.row}px`;
  out["color-scheme"] = dark ? "dark" : "light";
  return out;
}

function kebab(s: string): string {
  return s.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
}

/** Sets the tokens on the root element. */
export function applyTheme(p: Prefs): Scheme {
  const s = scheme(p.theme);
  const root = document.documentElement;
  for (const [k, v] of Object.entries(properties(s, p))) root.style.setProperty(k, v);
  root.dataset.scheme = s;
  return s;
}
