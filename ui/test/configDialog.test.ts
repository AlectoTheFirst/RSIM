// The model of the config dialog: the marks of the search, the steps over
// the matches, the picked lines, the text of an action and the columns.
import { checkCases } from "./cases";
import { describe, expect, it } from "vitest";
import {
  type ConfigLine,
  afterGap,
  chosenText,
  filterConfigLines,
  jumpScroll,
  markParts,
  matchRows,
  matchText,
  numberDigits,
  pickRange,
  stepMatch,
  textColumns,
  togglePick,
} from "../src/whatif/sources";

const LINES: ConfigLine[] = [
  { number: 1, text: "hostname r1" },
  { number: 15, text: "interface Loopback0" },
  { number: 16, text: " ip address 192.0.2.1 255.255.255.255" },
  { number: 40, text: "interface GigabitEthernet0/0/1" },
  { number: 41, text: " description to R2 interface" },
  { number: 42, text: " ip address 198.51.100.1 255.255.255.252" },
];

describe("the marks of the search in a line", () => {
  it("mark each match with the case of the line, and keep the text between them", checkCases([
    ["mark each match with the case of the line, and keep the text between them", () => {
      expect(markParts(" description to R2 interface", "INTER")).toEqual([
        { text: " description to R2 ", mark: false },
        { text: "inter", mark: true },
        { text: "face", mark: false },
      ]);
      expect(markParts("interface Loopback0", "interface")).toEqual([
        { text: "interface", mark: true },
        { text: " Loopback0", mark: false },
      ]);
    }],
    ["mark the digits of a line number", () => {
      expect(markParts("415", "15")).toEqual([
        { text: "4", mark: false },
        { text: "15", mark: true },
      ]);
    }],
  ]));

  it("mark 2 matches that touch as 2 runs, and no match that starts in the match before it", () => {
    expect(markParts("aaaa", "aa")).toEqual([
      { text: "aa", mark: true },
      { text: "aa", mark: true },
    ]);
    expect(markParts("aaa", "aa")).toEqual([
      { text: "aa", mark: true },
      { text: "a", mark: false },
    ]);
  });

  it("are none for an empty search, a search with no match and an empty line", () => {
    expect(markParts("hostname r1", "  ")).toEqual([{ text: "hostname r1", mark: false }]);
    expect(markParts("hostname r1", "ospf")).toEqual([{ text: "hostname r1", mark: false }]);
    expect(markParts("", "ospf")).toEqual([{ text: "", mark: false }]);
  });

  it("join to the text of the line", () => {
    for (const l of LINES) {
      for (const q of ["i", "ip address", "255", "0/0", "R2"]) {
        const parts = markParts(l.text, q);
        expect(parts.map((p) => p.text).join("")).toBe(l.text);
        expect(parts.filter((p) => p.mark).map((p) => p.text)).toEqual(l.text.match(new RegExp(q, "gi")) ?? []);
      }
    }
  });
});

describe("the matches of the search", () => {
  it("are the rows that the filter keeps, by the text or by the line number", checkCases([
    ["are the rows that the filter keeps, by the text or by the line number", () => {
      expect(matchRows(LINES, "interface")).toEqual([1, 3, 4]);
      expect(matchRows(LINES, "4")).toEqual([3, 4, 5]);
      for (const q of ["interface", "4", "ip", "zzz"]) {
        expect(matchRows(LINES, q).map((i) => LINES[i])).toEqual(filterConfigLines(LINES, q));
      }
    }],
    ["are none with no search text", () => {
      expect(matchRows(LINES, "")).toEqual([]);
      expect(matchRows(LINES, "  ")).toEqual([]);
    }],
  ]));

  it("step to the next and the previous match around the ends of the list", checkCases([
    ["step to the next and the previous match around the ends of the list", () => {
      const m = [1, 3, 4];
      expect(stepMatch(m, null, 1)).toBe(1);
      expect(stepMatch(m, null, -1)).toBe(4);
      expect(stepMatch(m, 1, 1)).toBe(3);
      expect(stepMatch(m, 4, 1)).toBe(1);
      expect(stepMatch(m, 3, -1)).toBe(1);
      expect(stepMatch(m, 1, -1)).toBe(4);
    }],
    ["step from a row that is not a match to the nearest match in the direction", () => {
      const m = [1, 3, 4];
      expect(stepMatch(m, 2, 1)).toBe(3);
      expect(stepMatch(m, 2, -1)).toBe(1);
      expect(stepMatch(m, 0, -1)).toBe(4);
      expect(stepMatch(m, 5, 1)).toBe(1);
    }],
    ["do not step with no match", () => {
      expect(stepMatch([], 2, 1)).toBeNull();
      expect(stepMatch([], null, -1)).toBeNull();
    }],
  ]));

  it("have the place of the current row as their label", () => {
    expect(matchText([1, 3, 4], 3, "interface")).toBe("2 of 3");
    expect(matchText([1, 3, 4], 2, "interface")).toBe("3 matches");
    expect(matchText([1, 3, 4], null, "interface")).toBe("3 matches");
    expect(matchText([5], 0, "252")).toBe("1 match");
    expect(matchText([], null, "ospf")).toBe("no match");
    expect(matchText([], null, " ")).toBe("");
  });
});

describe("the picked lines", () => {
  it("take a line on the first pick and lose it on the second", () => {
    const one = togglePick(new Set(), 15);
    expect([...one]).toEqual([15]);
    expect([...togglePick(one, 16)].sort((a, b) => a - b)).toEqual([15, 16]);
    expect([...togglePick(one, 15)]).toEqual([]);
    expect([...one]).toEqual([15]);
  });

  it("take the lines of a range of rows in either order, and keep the lines picked before", checkCases([
    ["take the lines of a range of rows in either order, and keep the lines picked before", () => {
      const before = new Set([1]);
      expect([...pickRange(LINES, 1, 3, before)].sort((a, b) => a - b)).toEqual([1, 15, 16, 40]);
      expect([...pickRange(LINES, 3, 1, before)].sort((a, b) => a - b)).toEqual([1, 15, 16, 40]);
      expect([...before]).toEqual([1]);
    }],
    ["take only the rows of the list for a range past its ends", () => {
      expect([...pickRange(LINES, -2, 0, new Set())]).toEqual([1]);
      expect([...pickRange(LINES, 4, 99, new Set())].sort((a, b) => a - b)).toEqual([41, 42]);
    }],
  ]));

  it("take the shown lines of a filtered list by their line numbers", () => {
    const shown = filterConfigLines(LINES, "ip address");
    expect([...pickRange(shown, 0, 1, new Set())].sort((a, b) => a - b)).toEqual([16, 42]);
  });
});

describe("the text of an action of the dialog", () => {
  it("is the picked lines in file order", () => {
    expect(chosenText(LINES, new Set([41, 15]), LINES, false)).toBe("interface Loopback0\n description to R2 interface");
  });

  it("is the picked lines also when the list shows only the matching lines", () => {
    const shown = filterConfigLines(LINES, "interface");
    expect(chosenText(LINES, new Set([16]), shown, true)).toBe(" ip address 192.0.2.1 255.255.255.255");
  });

  it("is the shown lines of a filtered list with no picked line", checkCases([
    ["is the shown lines of a filtered list with no picked line", () => {
      const shown = filterConfigLines(LINES, "ip address");
      expect(chosenText(LINES, new Set(), shown, true)).toBe(" ip address 192.0.2.1 255.255.255.255\n ip address 198.51.100.1 255.255.255.252");
    }],
    ["is empty with no picked line when the list shows all lines", () => {
      expect(chosenText(LINES, new Set(), LINES, false)).toBe("");
    }],
  ]));
});

describe("the columns of the list", () => {
  it("have a rule above a row that does not follow the line before it in the file", () => {
    expect(LINES.map((_, i) => afterGap(LINES, i))).toEqual([false, true, false, true, false, false]);
  });

  it("give the number column the digits of the largest line number", () => {
    expect(numberDigits(LINES)).toBe(2);
    expect(numberDigits([{ number: 3200, text: "" }, { number: 7, text: "" }])).toBe(4);
    expect(numberDigits([])).toBe(1);
  });

  it("give the text column the columns of the widest line, with a tab to the next stop of 8", () => {
    expect(textColumns(LINES)).toBe(" ip address 198.51.100.1 255.255.255.252".length);
    expect(textColumns([{ number: 1, text: "\tmtu 9000" }])).toBe(16);
    expect(textColumns([{ number: 1, text: "ab\tc" }])).toBe(9);
    expect(textColumns([])).toBe(0);
  });
});

describe("the scroll of the list after a step of the search", () => {
  it("stays for a row that the list shows with 3 rows above it and below it", () => {
    expect(jumpScroll(13, 160, 320, 16)).toBeNull();
    expect(jumpScroll(26, 160, 320, 16)).toBeNull();
  });

  it("puts a row at an edge of the view or outside it one third of the height below the top", checkCases([
    ["puts a row at an edge of the view or outside it one third of the height below the top", () => {
      expect(jumpScroll(27, 160, 320, 16)).toBe(27 * 16 - 106);
      expect(jumpScroll(12, 160, 320, 16)).toBe(12 * 16 - 106);
      expect(jumpScroll(200, 0, 300, 16)).toBe(3100);
    }],
    ["is the top of the list for a row in the first third", () => {
      expect(jumpScroll(2, 800, 320, 16)).toBe(0);
    }],
  ]));
});
