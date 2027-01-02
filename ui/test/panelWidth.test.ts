// The bounds of the width of the panel.
import { checkCases } from "./cases";
import { describe, expect, it } from "vitest";
import { panelWidthOf } from "../src/page/panelWidth";
import { SIZE } from "../src/theme";

describe("the width of the panel", () => {
  it("is at least the width of the theme", checkCases([
    ["is at least the width of the theme", () => {
      expect(panelWidthOf(100, 1600)).toBe(SIZE.panel);
    }],
    ["leaves the width of the theme for the content", () => {
      expect(panelWidthOf(1500, 1600)).toBe(1600 - SIZE.panel - SIZE.cardGap);
    }],
    ["is the width of the theme in a narrow layout", () => {
      expect(panelWidthOf(500, 600)).toBe(SIZE.panel);
    }],
    ["is a whole number of px", () => {
      expect(panelWidthOf(500.6, 1600)).toBe(501);
    }],
  ]));
});
