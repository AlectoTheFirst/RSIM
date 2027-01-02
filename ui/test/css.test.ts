// Each stylesheet uses the active theme and only its own component's inline properties.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import values from "postcss-value-parser";
import { describe, expect, it } from "vitest";
import { DEFAULT_PREFS, ROW_HEIGHTS, SCHEMES, properties } from "../src/theme";
import { SRC, declarations, styles } from "./styles";

const themes = SCHEMES.flatMap((s) => (["standard", "blue-orange"] as const).flatMap((colours) =>
  ROW_HEIGHTS.map((row) => ({ s, colours, row, keys: new Set(Object.keys(properties(s, { ...DEFAULT_PREFS, colours, row }))) })),
));

// The selector that consumes a variable and the component that sets it on itself or an ancestor.
const inline = [
  ["app.css", [".with-panel.open", ".panel-grip"], "page/Card.tsx", ["--panel-w"]],
  ["ladder/ladder.css", [".autosize"], "page/Parts.tsx", ["--chars"]],
  ["ladder/ladder.css", [".ladder"], "ladder/Ladder.tsx", ["--ladder-columns"]],
  ["tables/tables.css", [".thead", ".trow"], "tables/Table.tsx", ["--tgrid-columns"]],
  ["coverage/coverage.css", [".cov-row"], "coverage/CoverageView.tsx", ["--cov-columns"]],
  ["whatif/whatif.css", [".whatif-config-num"], "whatif/ConfigDialog.tsx", ["--config-digits"]],
  ["whatif/whatif.css", [".whatif-config-text"], "whatif/ConfigDialog.tsx", ["--config-columns"]],
  ["inventory/inventory.css", [".inv-seen"], "inventory/InventoryView.tsx", ["--inv-seen-rows"]],
  ["inventory/inventory.css", [".inv-row.seen"], "inventory/InventoryView.tsx", ["--inv-w-neighbour", "--inv-w-neighbour-device", "--inv-w-port"]],
  ["inventory/inventory.css", [".inv-row.ignored"], "inventory/InventoryView.tsx", ["--inv-w-ignored", "--inv-w-ignored-actor", "--inv-w-ignored-at"]],
  ["inventory/inventory.css", [".inv-row"], "inventory/InventoryView.tsx", ["device", "address", "vendor", "site", "credential", "route", "ssh", "trust"].map((k) => "--inv-w-" + k)],
] as const;
const local = new Set(inline.flatMap(([file, selectors, component, allowed]) => {
  const source = readFileSync(join(SRC, component), "utf8");
  const keys = new Set([...source.matchAll(/"(--[a-z0-9-]+)"\s*:/g)].map((m) => m[1]));
  return selectors.flatMap((s) => allowed.filter((k) => keys.has(k)).map((k) => [file, s, k].join(" ")));
}));

type Declaration = ReturnType<typeof declarations>[number];
const paint = /(^|-)color$|^(?:background(?:-image)?|fill|stroke|border(?:-(?:top|bottom|left|right))?|outline|box-shadow|text-shadow|text-decoration)$/;
const neutral = /^(?:inherit|transparent|underline|none|solid|dashed|inset|at|center|currentcolor|[+*/-]|[+-]?(?:\d+(?:\.\d+)?|\.\d+)%?)$/i;
const literalPaint = ({ prop, words, functions }: Declaration) => paint.test(prop) &&
  (functions.some((f) => !["var", "calc", "radial-gradient", "linear-gradient", "min", "max", "clamp"].includes(f)) ||
   words.some((w) => !neutral.test(w)));

function literalLength({ words }: Declaration) {
  return words.some((word) => {
    const parsed = values.unit(word);
    if (!parsed) return false;
    const unit = parsed.unit.toLowerCase();
    if (!/^(?:px|em|rem|pt|pc|cm|mm|in|q|r?(?:ex|cap|ic|lh|ch)|[sld]?v(?:h|w|i|b|min|max)|cq(?:w|h|i|b|min|max))$/.test(unit)) return false;
    return !(Number(parsed.number) === 1 && unit === "ch" || Number(parsed.number) === 100 && /^[sld]?v[wh]$/.test(unit));
  });
}

function literalWeight({ prop, words }: Declaration) {
  return (prop === "font" || prop === "font-weight") && words.some((w) => /^(?:[+-]?(?:\d*\.)?\d+|bold|bolder|lighter)$/i.test(w));
}

describe.each(styles)("the CSS of $file", ({ file, rules }) => {
  it("uses only properties inherited in every scheme and preference", () => {
    const external = rules.flatMap(({ selector, variables }) => variables
      .filter((k) => !selector.split(",").every((s) => local.has([file, s.trim(), k].join(" ")))).map((k) => ({ selector, k })));
    for (const { s, colours, row, keys } of themes) {
      expect(external.filter(({ k }) => !keys.has(k)), [s, colours, row].join(" ")).toEqual([]);
    }
  });

  it("has no colour literal", () => {
    expect(rules.filter(literalPaint)).toEqual([]);
  });

  it("uses lengths from the theme, zero, percentages, grid fractions, 1ch or a full viewport", () => {
    expect(rules.filter(literalLength)).toEqual([]);
  });

  it("has no font weight literal", () => {
    expect(rules.filter(literalWeight)).toEqual([]);
  });
});

it("recognizes signed dimensions, paint fallbacks and shorthand weights outside font declarations", () => {
  const rules = declarations("@font-face{font-weight:400}.probe{color:aqua;fill:var(--ink,color(display-p3 1 0 0));margin:-2px +1rem;font:italic 600 var(--size) sans-serif}");
  expect(rules.filter(literalPaint).map((r) => r.prop)).toEqual(["color", "fill"]);
  expect(rules.filter(literalLength).map((r) => r.prop)).toEqual(["margin"]);
  expect(rules.filter(literalWeight).map((r) => r.prop)).toEqual(["font"]);
});
