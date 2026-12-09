// Config source discovery from `functions` provenance spans, window chunking
// for `/v1/twins/{twin}/sources` (at most 200 lines per request), the files
// of the config sections of `/v1/twins/{twin}/config/sections`, and the
// model of the config dialog: the content of its body, the search with its
// marks, the steps over the matches, the picked lines, the text of a section
// and the widths of the columns.
import type { ConfigSection } from "../api/types";
import { isRowSpan, parseSpan } from "../tables/model";

/** Maximum lines accepted by one `/v1/twins/{twin}/sources` request. */
export const SOURCE_WINDOW_MAX = 200;

/** One collected text source file discovered from function provenance spans. */
export interface ConfigFileSpans {
  file: string;
  section: string;
  hash: string | null;
  /** Sorted, merged inclusive 1-based line ranges covered by spans. */
  ranges: [number, number][];
}

export interface ConfigLine {
  number: number;
  text: string;
}

/** Splits `<device>/<section>@<blob>` into section name and optional blob hash. */
export function parseSourceFile(file: string): { section: string; hash: string | null } {
  const slash = file.lastIndexOf("/");
  const tail = slash >= 0 ? file.slice(slash + 1) : file;
  const at = tail.indexOf("@");
  if (at > 0) return { section: tail.slice(0, at), hash: tail.slice(at + 1) || null };
  return { section: tail, hash: null };
}

/**
 * Extracts and merges non-row text source spans from `functions` table rows,
 * grouped by file with `config` ordered first.
 */
export function extractConfigFiles(columns: readonly string[], rows: readonly unknown[][]): ConfigFileSpans[] {
  const col = columns.indexOf("provenance");
  if (col < 0) return [];
  const byFile = new Map<string, [number, number][]>();
  for (const row of rows) {
    const cell = row[col];
    if (!Array.isArray(cell)) continue;
    for (const item of cell) {
      if (typeof item !== "string") continue;
      const span = parseSpan(item);
      if (!span || isRowSpan(span)) continue;
      const list = byFile.get(span.file);
      const pair: [number, number] = [span.first_line, span.last_line];
      if (list) list.push(pair);
      else byFile.set(span.file, [pair]);
    }
  }
  const out: ConfigFileSpans[] = [];
  for (const [file, list] of byFile) {
    list.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    const merged: [number, number][] = [];
    for (const [a, b] of list) {
      const prev = merged[merged.length - 1];
      if (prev && a <= prev[1] + 1) prev[1] = Math.max(prev[1], b);
      else merged.push([a, b]);
    }
    const { section, hash } = parseSourceFile(file);
    out.push({ file, section, hash, ranges: merged });
  }
  out.sort((a, b) => {
    const aCfg = a.section === "config" ? 0 : 1;
    const bCfg = b.section === "config" ? 0 : 1;
    if (aCfg !== bCfg) return aCfg - bCfg;
    return a.section.localeCompare(b.section) || a.file.localeCompare(b.file);
  });
  return out;
}

/** The config sections of a device as files, in the order of the answer. The range of a file is each line of its section. */
export function sectionFiles(sections: readonly ConfigSection[]): ConfigFileSpans[] {
  return sections.map((s) => ({
    file: s.file,
    section: s.section,
    hash: parseSourceFile(s.file).hash,
    ranges: s.lines > 0 ? [[1, s.lines]] : [],
  }));
}

/**
 * Packs sorted, merged line ranges into request windows of at most `maxLines`
 * lines, where each window starts and ends on a covered line.
 */
export function chunkSpanRanges(ranges: readonly [number, number][], maxLines: number = SOURCE_WINDOW_MAX): [number, number][] {
  if (ranges.length === 0 || maxLines < 1) return [];
  const pieces: [number, number][] = [];
  for (const [a, b] of ranges) {
    let cur = a;
    while (cur <= b) {
      const end = Math.min(b, cur + maxLines - 1);
      pieces.push([cur, end]);
      cur = end + 1;
    }
  }
  const windows: [number, number][] = [];
  for (const [a, b] of pieces) {
    const prev = windows[windows.length - 1];
    if (prev && b - prev[0] + 1 <= maxLines) prev[1] = b;
    else windows.push([a, b]);
  }
  return windows;
}

/** True when the text or the number of `l` holds `q`, a text in lower case. */
function holds(l: ConfigLine, q: string): boolean {
  return l.text.toLowerCase().includes(q) || String(l.number).includes(q);
}

/** Filters config lines by case-insensitive text or line number substring. */
export function filterConfigLines(lines: readonly ConfigLine[], query: string): ConfigLine[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...lines];
  return lines.filter((l) => holds(l, q));
}

/** Joins the lines whose 1-based numbers are in `selected` in file order. */
export function selectedLinesText(lines: readonly ConfigLine[], selected: ReadonlySet<number>): string {
  return lines
    .filter((l) => selected.has(l.number))
    .map((l) => l.text)
    .join("\n");
}

/** A run of a text; `mark` is true for a match of the search. */
export interface TextPart {
  text: string;
  mark: boolean;
}

/**
 * The runs of `text` with each match of `query` marked. The match ignores
 * the case, and a match starts at or after the end of the match before it.
 * A text whose lower case has another length has no mark.
 */
export function markParts(text: string, query: string): TextPart[] {
  const q = query.trim().toLowerCase();
  const lower = text.toLowerCase();
  if (!q || lower.length !== text.length) return [{ text, mark: false }];
  const out: TextPart[] = [];
  let at = 0;
  for (let i = lower.indexOf(q); i >= 0; i = lower.indexOf(q, at)) {
    if (i > at) out.push({ text: text.slice(at, i), mark: false });
    out.push({ text: text.slice(i, i + q.length), mark: true });
    at = i + q.length;
  }
  if (at < text.length || out.length === 0) out.push({ text: text.slice(at), mark: false });
  return out;
}

/** The rows of `lines` that `filterConfigLines` keeps for `query`, as indexes; none with no query. */
export function matchRows(lines: readonly ConfigLine[], query: string): number[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const out: number[] = [];
  lines.forEach((l, i) => {
    if (holds(l, q)) out.push(i);
  });
  return out;
}

/**
 * The match after row `current` for the step 1 and before it for the step
 * -1, around the ends of the list. With no current row, the first match for
 * the step 1 and the last match for the step -1. Null with no match.
 */
export function stepMatch(matches: readonly number[], current: number | null, step: 1 | -1): number | null {
  if (matches.length === 0) return null;
  const first = matches[0]!;
  const last = matches[matches.length - 1]!;
  if (current === null) return step === 1 ? first : last;
  if (step === 1) return matches.find((m) => m > current) ?? first;
  for (let i = matches.length - 1; i >= 0; i--) {
    if (matches[i]! < current) return matches[i]!;
  }
  return last;
}

/**
 * The label of the matches of a search: the place of the current row among
 * the matching lines as `3 of 17`, `17 matches` when the current row is not
 * a match, `no match` with none, and no text with no query.
 */
export function matchText(matches: readonly number[], current: number | null, query: string): string {
  if (!query.trim()) return "";
  if (matches.length === 0) return "no match";
  const at = current === null ? -1 : matches.indexOf(current);
  if (at >= 0) return `${at + 1} of ${matches.length}`;
  return matches.length === 1 ? "1 match" : `${matches.length} matches`;
}

/** `picked` with the line `number` added, or removed when `picked` holds it. */
export function togglePick(picked: ReadonlySet<number>, number: number): Set<number> {
  const next = new Set(picked);
  if (!next.delete(number)) next.add(number);
  return next;
}

/** `picked` with the number of each line of `shown` from row `from` to row `to`, in either order. */
export function pickRange(shown: readonly ConfigLine[], from: number, to: number, picked: ReadonlySet<number>): Set<number> {
  const next = new Set(picked);
  const a = Math.max(0, Math.min(from, to));
  const b = Math.min(shown.length - 1, Math.max(from, to));
  for (let i = a; i <= b; i++) next.add(shown[i]!.number);
  return next;
}

/**
 * The text that an action of the dialog takes: the picked lines in file
 * order, else the shown lines when the list shows only the matching lines,
 * else no text.
 */
export function chosenText(lines: readonly ConfigLine[], picked: ReadonlySet<number>, shown: readonly ConfigLine[], filtered: boolean): string {
  if (picked.size > 0) return selectedLinesText(lines, picked);
  return filtered ? shown.map((l) => l.text).join("\n") : "";
}

/** The text of a `replace-section` edit of the lines `lines`, each line as the dialog shows it. */
export function sectionText(lines: readonly ConfigLine[]): string {
  return lines.map((l) => l.text).join("\n");
}

/** True when the file has lines between row `i` of `lines` and the row before it that `lines` does not hold. */
export function afterGap(lines: readonly ConfigLine[], i: number): boolean {
  const prev = lines[i - 1];
  const line = lines[i];
  return prev !== undefined && line !== undefined && line.number !== prev.number + 1;
}

/** The tab stops of a config line are 8 columns apart. */
const TAB = 8;

/** The columns of the widest text of `lines`, where a character is one column and a tab ends at the next tab stop. */
export function textColumns(lines: readonly ConfigLine[]): number {
  let max = 0;
  for (const l of lines) {
    let col = 0;
    for (const ch of l.text) col = ch === "\t" ? (Math.floor(col / TAB) + 1) * TAB : col + 1;
    if (col > max) max = col;
  }
  return max;
}

/** The digits of the largest line number of `lines`. */
export function numberDigits(lines: readonly ConfigLine[]): number {
  let max = 0;
  for (const l of lines) if (l.number > max) max = l.number;
  return String(max).length;
}

/** The rows that the list shows above and below the row of a step of the search. */
export const JUMP_MARGIN = 3;

/**
 * The scroll offset that shows row `i` of rows of the height `h` after a
 * step of the search: the row one third of `height` below the top of the
 * list. Null when the list at the offset `top` shows the row with
 * `JUMP_MARGIN` rows above it and below it.
 */
export function jumpScroll(i: number, top: number, height: number, h: number): number | null {
  const y = i * h;
  const margin = JUMP_MARGIN * h;
  if (y >= top + margin && y + h <= top + height - margin) return null;
  return Math.max(0, y - Math.floor(height / 3));
}

/** The content of the body of the config dialog. */
export type ConfigBody = "problem" | "loading" | "no-text" | "no-match" | "lines";

/**
 * The content of the body of the config dialog for the problem text of a
 * failed read, a read that runs, the number of the lines of the file and the
 * number of the lines that the list shows. A failed read with an empty
 * problem text is `problem`.
 */
export function configBody(error: string | null, busy: boolean, lines: number, shown: number): ConfigBody {
  if (error !== null) return "problem";
  if (busy) return "loading";
  if (lines === 0) return "no-text";
  return shown === 0 ? "no-match" : "lines";
}
