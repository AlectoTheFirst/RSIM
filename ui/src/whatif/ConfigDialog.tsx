// The config dialog of a device: the collected text files from the
// provenance spans of the table `functions`, their masked lines from
// `/v1/twins/{twin}/sources`, the search with its marks, and the picked
// lines as the text of a config edit.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiProblem, allRows, getSourceLines } from "../api/client";
import { problemText } from "../auth/model";
import { Empty } from "../page/Card";
import { Dialog } from "../page/Dialog";
import { Icon } from "../page/Icon";
import { Segmented } from "../page/Segmented";
import { useVirtualRows } from "../page/VirtualRows";
import { moveCurrent } from "../page/virtual";
import { TYPE } from "../theme";
import {
  type ConfigFileSpans,
  type ConfigLine,
  SOURCE_WINDOW_MAX,
  afterGap,
  chosenText,
  chunkSpanRanges,
  extractConfigFiles,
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
} from "./sources";

export interface ConfigDialogProps {
  twin: string;
  device: string;
  onClose: () => void;
  /** Called with section name and selected text for a `merge-snippet` edit. */
  onUseSnippet?: (section: string, text: string) => void;
  /** Called with section name and selected text for a `patch-stanza` edit. */
  onUsePatch?: (section: string, text: string) => void;
  /** Called with section name, blob hash and full loaded text for `replace-section`. */
  onUseReplace?: (section: string, hash: string | null, text: string) => void;
}

/** Maximum `/sources` window requests per file load. */
const MAX_WINDOWS = 16;

/** The lines that the list shows while the search has a text. */
const SHOWS = ["all", "matching"] as const;
type Show = (typeof SHOWS)[number];

let lists = 0;

/** The text with each match of the search in a `mark`. */
function Marked(props: { text: string; query: string }) {
  return <>{markParts(props.text, props.query).map((p) => (p.mark ? <mark>{p.text}</mark> : p.text))}</>;
}

/**
 * The lines with their numbers, with virtual rows. The list takes the
 * focus. The arrow keys, Page Up, Page Down, Home and End move the current
 * row, and with Shift they pick the rows from the anchor. Space and Enter
 * pick the current row or remove its pick, as a click does. A click with
 * Shift picks the rows from the anchor.
 */
function ConfigLines(props: {
  lines: readonly ConfigLine[];
  query: string;
  picked: ReadonlySet<number>;
  current: number | null;
  /** True when the current row comes from a step of the search. */
  jump: boolean;
  /** True when a row after lines that the list does not hold has a rule above it. */
  gaps: boolean;
  resetKey: string;
  onMove: (i: number, range: boolean) => void;
  onPick: (i: number, range: boolean) => void;
}) {
  const [id] = useState(() => `config-lines-${++lists}`);
  const v = useVirtualRows({ count: props.lines.length, rowHeight: TYPE.value.line, resetKey: props.resetKey });
  const digits = useMemo(() => numberDigits(props.lines), [props.lines]);
  const columns = useMemo(() => textColumns(props.lines), [props.lines]);

  // After the effect of `useVirtualRows` that scrolls to the top for a new `resetKey`.
  useEffect(() => {
    const b = v.boxRef.current;
    if (props.current === null || !b) return;
    if (!props.jump) {
      v.scrollTo(props.current);
      return;
    }
    const y = jumpScroll(props.current, b.scrollTop, b.clientHeight, TYPE.value.line);
    if (y !== null) b.scrollTop = y;
  }, [props.current, props.resetKey]);

  const { first, end, padTop, padBottom } = v.window;
  const rows: preact.JSX.Element[] = [];
  for (let i = first; i < end; i++) {
    const l = props.lines[i]!;
    const cls = ["whatif-config-line", i === props.current ? "current" : "", props.gaps && afterGap(props.lines, i) ? "gap" : ""].filter(Boolean).join(" ");
    rows.push(
      <div
        key={l.number}
        id={`${id}-${i}`}
        class={cls}
        role="option"
        aria-selected={props.picked.has(l.number)}
        onMouseDown={(e) => {
          if (e.shiftKey) e.preventDefault();
        }}
        onClick={(e) => props.onPick(i, e.shiftKey)}
      >
        <span class="t-index whatif-config-num">
          <Marked text={String(l.number)} query={props.query} />
        </span>
        <span class="t-value whatif-config-text">
          <Marked text={l.text} query={props.query} />
        </span>
      </div>,
    );
  }

  return (
    <div
      ref={v.boxRef}
      class="vrows whatif-config-lines"
      style={{ "--config-digits": String(digits), "--config-columns": String(columns) }}
      onScroll={v.onScroll}
      tabIndex={0}
      role="listbox"
      aria-label="Config lines"
      aria-multiselectable="true"
      aria-activedescendant={props.current !== null && props.current < props.lines.length ? `${id}-${props.current}` : undefined}
      onKeyDown={(e) => {
        if (e.key === " " || e.key === "Enter") {
          if (props.current === null) return;
          e.preventDefault();
          props.onPick(props.current, false);
          return;
        }
        const next = moveCurrent(e.key, props.current, props.lines.length, v.pageRows);
        if (next === null) return;
        e.preventDefault();
        props.onMove(next, e.shiftKey);
      }}
    >
      <div class="whatif-config-rows">
        <div style={{ height: `${padTop}px` }} />
        {rows}
        <div style={{ height: `${padBottom}px` }} />
      </div>
    </div>
  );
}

export function ConfigDialog(props: ConfigDialogProps) {
  const { twin, device } = props;
  const [files, setFiles] = useState<ConfigFileSpans[] | null>(null);
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [lines, setLines] = useState<ConfigLine[]>([]);
  const [truncated, setTruncated] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [show, setShow] = useState<Show>("all");
  const [picked, setPicked] = useState<ReadonlySet<number>>(() => new Set());
  // The current row of the list, and whether it comes from a step of the search.
  const [cursor, setCursor] = useState<{ row: number | null; jump: boolean }>({ row: null, jump: false });
  const current = cursor.row;
  const [anchor, setAnchor] = useState<number | null>(null);
  // The number of the newest read: the answer of an older read is dropped.
  const read = useRef(0);

  const loadFileLines = async (f: ConfigFileSpans, id: number) => {
    setBusy(true);
    setError(null);
    setPicked(new Set());
    try {
      const windows = chunkSpanRanges(f.ranges);
      const byNum = new Map<number, string>();
      for (const [first_line, last_line] of windows.slice(0, MAX_WINDOWS)) {
        try {
          const out = await getSourceLines(twin, { file: f.file, first_line, last_line });
          for (const line of out.lines) byNum.set(line.number, line.text);
        } catch (e: unknown) {
          if (e instanceof ApiProblem && e.code === "not_a_source_span") continue;
          throw e;
        }
      }
      if (id !== read.current) return;
      setLines([...byNum.entries()].sort((a, b) => a[0] - b[0]).map(([number, text]) => ({ number, text })));
      setTruncated(windows.length > MAX_WINDOWS);
    } catch (e: unknown) {
      if (id !== read.current) return;
      setLines([]);
      setTruncated(false);
      setError(problemText(e));
    }
    setBusy(false);
  };

  const discover = async () => {
    const id = ++read.current;
    setBusy(true);
    setError(null);
    setLines([]);
    setPicked(new Set());
    try {
      const table = await allRows(twin, "functions", { device: device.trim(), columns: "provenance" });
      if (id !== read.current) return;
      const found = extractConfigFiles(table.columns, table.rows);
      setFiles(found);
      const first = found[0];
      if (!first) {
        setSelectedFile("");
        setBusy(false);
        return;
      }
      setSelectedFile(first.file);
      await loadFileLines(first, id);
    } catch (e: unknown) {
      if (id !== read.current) return;
      setFiles([]);
      setSelectedFile("");
      setError(problemText(e));
      setBusy(false);
    }
  };

  useEffect(() => {
    setFiles(null);
    setSelectedFile("");
    setQuery("");
    void discover();
    return () => {
      read.current++;
    };
  }, [twin, device]);

  const activeFile = useMemo(() => files?.find((f) => f.file === selectedFile) ?? null, [files, selectedFile]);
  const filtered = show === "matching" && query.trim() !== "";
  const shown = useMemo(() => (filtered ? filterConfigLines(lines, query) : lines), [lines, query, filtered]);
  const matches = useMemo(() => matchRows(shown, query), [shown, query]);

  useEffect(() => {
    setCursor({ row: stepMatch(matches, null, 1), jump: true });
    setAnchor(null);
  }, [matches]);

  const step = (d: 1 | -1) => {
    const next = stepMatch(matches, current, d);
    if (next === null) return;
    setCursor({ row: next, jump: true });
    setAnchor(next);
  };

  const pick = (i: number, range: boolean) => {
    const line = shown[i];
    if (!line) return;
    if (range && anchor !== null) {
      setPicked((p) => pickRange(shown, anchor, i, p));
    } else {
      setPicked((p) => togglePick(p, line.number));
      setAnchor(i);
    }
    setCursor({ row: i, jump: false });
  };

  const move = (i: number, range: boolean) => {
    if (range) {
      const from = anchor ?? current ?? i;
      setPicked((p) => pickRange(shown, from, i, p));
      setAnchor(from);
    } else {
      setAnchor(i);
    }
    setCursor({ row: i, jump: false });
  };

  const text = useMemo(() => chosenText(lines, picked, shown, filtered), [lines, picked, shown, filtered]);

  const use = (run: () => void) => {
    run();
    props.onClose();
  };

  const foot =
    activeFile && lines.length > 0 ? (
      <>
        <button type="button" onClick={() => setPicked(new Set(shown.map((l) => l.number)))} disabled={shown.length === 0}>
          Select shown
        </button>
        {picked.size > 0 ? (
          <button type="button" onClick={() => setPicked(new Set())}>
            Clear ({picked.size})
          </button>
        ) : null}
        {props.onUseSnippet ? (
          <button type="button" disabled={!text} onClick={() => use(() => props.onUseSnippet!(activeFile.section, text))}>
            Use in snippet
          </button>
        ) : null}
        {props.onUsePatch ? (
          <button type="button" disabled={!text} onClick={() => use(() => props.onUsePatch!(activeFile.section, text))}>
            Use in stanza patch
          </button>
        ) : null}
        {props.onUseReplace ? (
          <button
            type="button"
            onClick={() => use(() => props.onUseReplace!(activeFile.section, activeFile.hash, lines.map((l) => l.text).join("\n")))}
          >
            Use full section
          </button>
        ) : null}
      </>
    ) : undefined;

  return (
    <Dialog title="Config" label={`Config of ${device}`} head={<span class="t-value muted">{device}</span>} foot={foot} onClose={props.onClose}>
      <div class="whatif-config-bar">
        {files && files.length > 1 ? (
          <select
            aria-label="Config source file"
            class="t-value"
            value={selectedFile}
            disabled={busy}
            onChange={(e) => {
              const next = files.find((f) => f.file === e.currentTarget.value);
              if (!next) return;
              setSelectedFile(next.file);
              void loadFileLines(next, ++read.current);
            }}
          >
            {files.map((f) => (
              <option key={f.file} value={f.file}>
                {f.section}
              </option>
            ))}
          </select>
        ) : activeFile ? (
          <span class="t-value muted">{activeFile.section}</span>
        ) : null}
        <input
          type="search"
          autofocus
          class="t-value whatif-config-search"
          value={query}
          placeholder="Search config"
          aria-label="Search config"
          onInput={(e) => setQuery(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              step(e.shiftKey ? -1 : 1);
            } else if (e.key === "Escape" && query) {
              e.preventDefault();
              e.stopPropagation();
              setQuery("");
            }
          }}
        />
        {query.trim() ? (
          <>
            <span class="t-index muted whatif-config-matches" role="status">
              {matchText(matches, current, query)}
            </span>
            <button type="button" class="icon" aria-label="Previous match" disabled={matches.length === 0} onClick={() => step(-1)}>
              <Icon name="previous" />
            </button>
            <button type="button" class="icon" aria-label="Next match" disabled={matches.length === 0} onClick={() => step(1)}>
              <Icon name="next" />
            </button>
            <Segmented label="Lines" value={show} options={SHOWS} onChange={setShow} />
          </>
        ) : null}
        <button type="button" disabled={busy} onClick={() => void discover()}>
          Reload
        </button>
      </div>

      {error ? (
        <Empty problem>{error}</Empty>
      ) : busy ? (
        <Empty>loading config lines</Empty>
      ) : lines.length === 0 ? (
        <Empty>no config text</Empty>
      ) : shown.length === 0 ? (
        <Empty>no matching lines</Empty>
      ) : (
        <ConfigLines
          lines={shown}
          query={query}
          picked={picked}
          current={current}
          jump={cursor.jump}
          gaps={!filtered}
          resetKey={`${selectedFile}|${filtered ? query.trim().toLowerCase() : ""}`}
          onMove={move}
          onPick={pick}
        />
      )}

      {truncated ? <span class="t-label muted">showing first {MAX_WINDOWS * SOURCE_WINDOW_MAX} lines</span> : null}
    </Dialog>
  );
}
