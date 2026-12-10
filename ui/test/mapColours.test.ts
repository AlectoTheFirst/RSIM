// The colours of the topology map: the default of each scheme, the colours
// that a person changed, and their store.
import { describe, expect, it, vi } from "vitest";
import {
  COLOURS,
  type ColourToken,
  DEFAULT_PREFS,
  MAP_COLOURS,
  MAP_COLOUR_GROUPS,
  type MapColourId,
  type Prefs,
  SCHEMES,
  SIZE,
  type Scheme,
  loadPrefs,
  mapColourDefault,
  mapColourProperty,
  mapColourValue,
  prefsOf,
  properties,
  savePrefs,
  withMapColour,
  withoutMapColours,
} from "../src/theme";

const channel = (c: number) => {
  const s = c / 255;
  return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
};

const luminance = (hex: string) => {
  const [r, g, b] = [1, 3, 5].map((i) => channel(parseInt(hex.slice(i, i + 2), 16))) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};

/** The WCAG contrast ratio of 2 colours. */
const contrast = (a: string, b: string) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
};

const GROUNDS: ColourToken[] = ["ground", "surface", "raise", "selected"];
/** The map colours of a line or of a border that a person must see on the map ground. */
const LINES: MapColourId[] = ["link", "link-outside", "tunnel", "session-up", "session-down", "session-unknown", "line-selected", "path", "whatif-link-down", "card-border", "ring", "focus"];
/** The map colours of text. */
const TEXT: MapColourId[] = ["card-name", "card-sub", "quiet-text", "label-text", "speed-text", "state-tag", "whatif-tag", "band-label"];

describe("the list of the map colours", () => {
  it("has 40 colours, each with an id and a name of its own and a group of the dialog", () => {
    expect(MAP_COLOURS).toHaveLength(40);
    expect(new Set(MAP_COLOURS.map((m) => m.id)).size).toBe(40);
    expect(new Set(MAP_COLOURS.map((m) => m.name)).size).toBe(40);
    for (const m of MAP_COLOURS) expect(MAP_COLOUR_GROUPS, m.id).toContain(m.group);
    for (const g of MAP_COLOUR_GROUPS) expect(MAP_COLOURS.some((m) => m.group === g), g).toBe(true);
  });

  it("has the colours of the lines of the 3 layers", () => {
    const token = (id: MapColourId) => MAP_COLOURS.find((m) => m.id === id)!.token;
    expect(token("link")).toBe("control");
    expect(token("tunnel")).toBe("tunnel");
    expect(token("session-up")).toBe("deliver");
    expect(token("session-down")).toBe("drop");
    expect(token("session-unknown")).toBe("ink-muted");
  });
});

describe.each(SCHEMES)("the default map colours of the scheme %s", (name: Scheme) => {
  const c = COLOURS[name];

  it.each(GROUNDS)("the tunnel colour has 4.5:1 on %s", (ground) => {
    expect(contrast(c.tunnel, c[ground])).toBeGreaterThanOrEqual(4.5);
  });

  it.each(["standard", "blue-orange"] as const)("each line colour has 3:1 on the map ground with the colours %s", (colours) => {
    const ground = mapColourDefault(name, colours, "ground");
    for (const id of LINES) expect(contrast(mapColourDefault(name, colours, id), ground), id).toBeGreaterThanOrEqual(3);
  });

  it.each(["standard", "blue-orange"] as const)("each text colour has 4.5:1 on the card fill, the label fill and the band fill with the colours %s", (colours) => {
    for (const fill of ["card-fill", "label-fill", "count-fill", "band-fill"] as const) {
      for (const id of TEXT) expect(contrast(mapColourDefault(name, colours, id), mapColourDefault(name, colours, fill)), `${id} on ${fill}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("the tunnel colour is not the colour of a physical link, of a state or of the selection", () => {
    const others: MapColourId[] = ["link", "session-up", "session-down", "session-unknown", "line-selected", "path", "whatif-link-down"];
    if (name === "mono") return;
    for (const id of others) expect(mapColourDefault(name, "standard", id), id).not.toBe(mapColourDefault(name, "standard", "tunnel"));
  });

  it("each default is the value of its token in lower case", () => {
    for (const m of MAP_COLOURS) {
      expect(mapColourDefault(name, "standard", m.id), m.id).toBe(c[m.token].toLowerCase());
      expect(mapColourDefault(name, "standard", m.id), m.id).toMatch(/^#[0-9a-f]{6}$/);
    }
  });

  it("the defaults of deliver and drop are their second colours with the colours blue and orange", () => {
    expect(mapColourDefault(name, "blue-orange", "session-up")).toBe(c["deliver-alt"].toLowerCase());
    expect(mapColourDefault(name, "blue-orange", "session-down")).toBe(c["drop-alt"].toLowerCase());
    expect(mapColourDefault(name, "blue-orange", "state-tag")).toBe(c["drop-alt"].toLowerCase());
    expect(mapColourDefault(name, "blue-orange", "tunnel")).toBe(c.tunnel.toLowerCase());
  });
});

describe("the properties of the map colours", () => {
  it.each(SCHEMES)("sets each map colour to its token in the scheme %s", (name: Scheme) => {
    const p = properties(name, DEFAULT_PREFS);
    for (const m of MAP_COLOURS) expect(p[mapColourProperty(m.id)], m.id).toBe(`var(--${m.token})`);
    expect(p["--tunnel"]).toBe(COLOURS[name].tunnel);
  });

  it("sets a changed colour for its scheme only", () => {
    const prefs: Prefs = { ...DEFAULT_PREFS, map: { dark: { tunnel: "#00aaff" } } };
    expect(properties("dark", prefs)["--map-colour-tunnel"]).toBe("#00aaff");
    expect(properties("dark", prefs)["--map-colour-link"]).toBe("var(--control)");
    expect(properties("light", prefs)["--map-colour-tunnel"]).toBe("var(--tunnel)");
  });

  it("mixes each tint from its map colour and the map colour of its ground", () => {
    const p = properties("light", DEFAULT_PREFS);
    expect(p["--map-colour-state-tag-tint"]).toBe("color-mix(in srgb, var(--map-colour-state-tag) 14%, var(--map-colour-label-fill))");
    expect(p["--map-colour-whatif-tag-tint"]).toBe("color-mix(in srgb, var(--map-colour-whatif-tag) 14%, var(--map-colour-label-fill))");
    expect(p["--map-colour-end-deliver-tint"]).toBe("color-mix(in srgb, var(--map-colour-end-deliver) 14%, var(--map-colour-card-fill))");
    expect(p["--map-colour-end-drop-tint"]).toBe("color-mix(in srgb, var(--map-colour-end-drop) 14%, var(--map-colour-card-fill))");
  });

  it("gives no map colour the name of a colour token or of a size", () => {
    const kebab = (k: string) => `--${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`;
    const taken = new Set([...Object.keys(COLOURS.light).map((k) => `--${k}`), ...Object.keys(SIZE).map(kebab)]);
    const names = MAP_COLOURS.flatMap((m) => [mapColourProperty(m.id), `${mapColourProperty(m.id)}-tint`]);
    expect(names.filter((k) => taken.has(k))).toEqual([]);
  });
});

describe("the changed map colours of the preferences", () => {
  it("has the changed colour of a scheme, and the default of each other colour", () => {
    const p = withMapColour(DEFAULT_PREFS, "light", "tunnel", "#123456");
    expect(p.map).toEqual({ light: { tunnel: "#123456" } });
    expect(mapColourValue("light", p, "tunnel")).toBe("#123456");
    expect(mapColourValue("light", p, "link")).toBe(COLOURS.light.control.toLowerCase());
    expect(mapColourValue("dark", p, "tunnel")).toBe(COLOURS.dark.tunnel.toLowerCase());
  });

  it("keeps the colours of each other scheme and the other preferences", () => {
    const a = withMapColour({ ...DEFAULT_PREFS, theme: "dark", row: 32 }, "dark", "link", "#ABCDEF");
    const b = withMapColour(a, "mono", "tunnel", "#222222");
    expect(b).toEqual({ theme: "dark", colours: "standard", row: 32, map: { dark: { link: "#abcdef" }, mono: { tunnel: "#222222" } } });
  });

  it("sets one colour to its default", () => {
    const a = withMapColour(withMapColour(DEFAULT_PREFS, "light", "tunnel", "#123456"), "light", "link", "#654321");
    expect(withMapColour(a, "light", "tunnel", null).map).toEqual({ light: { link: "#654321" } });
  });

  it("has no key `map` when the last changed colour goes", () => {
    const a = withMapColour(DEFAULT_PREFS, "light", "tunnel", "#123456");
    expect(withMapColour(a, "light", "tunnel", null)).toEqual(DEFAULT_PREFS);
  });

  it("sets each colour of a scheme to its default and keeps the other schemes", () => {
    const a = withMapColour(withMapColour(DEFAULT_PREFS, "light", "tunnel", "#123456"), "dark", "link", "#654321");
    expect(withoutMapColours(a, "light").map).toEqual({ dark: { link: "#654321" } });
    expect(withoutMapColours(withoutMapColours(a, "light"), "dark")).toEqual(DEFAULT_PREFS);
  });

  it("keeps only the schemes, the ids and the colour values that the UI has", () => {
    const stored = {
      map: {
        light: { tunnel: "#A6246E", link: "red", "no-such-colour": "#000000", path: "#12345", ring: 7 },
        sepia: { tunnel: "#000000" },
        dark: { link: "var(--drop)" },
        mono: "#000000",
      },
    } as unknown as Partial<Prefs>;
    expect(prefsOf(stored)).toEqual({ ...DEFAULT_PREFS, map: { light: { tunnel: "#a6246e" } } });
    expect(prefsOf({ map: "blue" } as unknown as Partial<Prefs>)).toEqual(DEFAULT_PREFS);
    expect(prefsOf({ map: {} })).toEqual(DEFAULT_PREFS);
    expect("map" in prefsOf({ map: { light: {} } })).toBe(false);
  });
});

describe("the store of the map colours", () => {
  function fakeStore(init: Record<string, string>) {
    const m = new Map(Object.entries(init));
    vi.stubGlobal("localStorage", { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) });
    return m;
  }

  it("reads back the saved map colours with the theme", () => {
    const m = fakeStore({});
    const p = withMapColour({ ...DEFAULT_PREFS, theme: "darcula" }, "darcula", "session-up", "#00ff88");
    savePrefs(p);
    expect(JSON.parse(m.get("rsim.prefs.v2")!)).toEqual({ theme: "darcula", colours: "standard", row: 24, map: { darcula: { "session-up": "#00ff88" } } });
    expect(loadPrefs()).toEqual(p);
    vi.unstubAllGlobals();
  });

  it("has no map colours for a store with none", () => {
    fakeStore({ "rsim.prefs.v2": JSON.stringify({ theme: "light", colours: "standard", row: 28 }) });
    expect(loadPrefs()).toEqual({ theme: "light", colours: "standard", row: 28 });
    vi.unstubAllGlobals();
  });
});
