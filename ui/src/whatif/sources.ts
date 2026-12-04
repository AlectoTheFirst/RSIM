// Config source discovery from `functions` provenance spans, window chunking
// for `/v1/twins/{twin}/sources` (at most 200 lines per request), and line
// filtering and selection helpers.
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

/** Filters config lines by case-insensitive text or line number substring. */
export function filterConfigLines(lines: readonly ConfigLine[], query: string): ConfigLine[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...lines];
  return lines.filter((l) => l.text.toLowerCase().includes(q) || String(l.number).includes(q));
}

/** Joins the lines whose 1-based numbers are in `selected` in file order. */
export function selectedLinesText(lines: readonly ConfigLine[], selected: ReadonlySet<number>): string {
  return lines
    .filter((l) => selected.has(l.number))
    .map((l) => l.text)
    .join("\n");
}
