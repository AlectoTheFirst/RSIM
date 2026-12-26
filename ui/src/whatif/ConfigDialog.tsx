// The config dialog of a device: the files and the lines of
// `useDeviceConfig`, the search with its marks, and the picked lines or the
// whole section as the text of a config edit.
import { NO_FILL } from "../page/nofill";
import { useEffect, useMemo, useState } from "preact/hooks";
import { Empty } from "../page/Card";
import { Dialog } from "../page/Dialog";
import { Icon } from "../page/Icon";
import { Segmented } from "../page/Segmented";
import { useVirtualRows } from "../page/VirtualRows";
import { moveCurrent } from "../page/virtual";
import { TYPE } from "../theme";
import { MAX_WINDOWS, useCanUnmask, useDeviceConfig } from "./configRead";
import {
  type ConfigLine,
  SOURCE_WINDOW_MAX,
  afterGap,
  chosenText,
  configBody,
  filterConfigLines,
  jumpScroll,
  markParts,
  matchRows,
  matchText,
  numberDigits,
  pickRange,
  sectionText,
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
  /** Called with section name, blob hash and the text of each line of the section for `replace-section`. */
  onUseReplace?: (section: string, hash: string | null, text: string) => void;
}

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
  const allowed = useCanUnmask();
  const key = JSON.stringify([props.twin,props.device]);
  const [unmasked,setUnmasked] = useState<string | null>(null);
  const reveal = allowed && unmasked === key;
  useEffect(()=>{
    if (!reveal) {
      setUnmasked(null);
      return;
    }
    const hide = () => setUnmasked(null);
    const changed = () => { if (document.hidden) hide(); };
    document.addEventListener("visibilitychange",changed);
    const timer = setTimeout(hide,5*60*1000);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange",changed);
    };
  },[key,reveal]);
  // Remount the viewer so text, selections and searches disappear together.
  return <ConfigViewer {...props} key={key+reveal} reveal={reveal}
    toggle={allowed ? ()=>setUnmasked(reveal ? null : key) : undefined} />;
}

function ConfigViewer(props: ConfigDialogProps & {reveal:boolean; toggle:(()=>void) | undefined}) {
  const { twin, device } = props;
  const { files, selectedFile, lines, whole, truncated, busy, error, reload, select } = useDeviceConfig(twin, device, props.reveal);
  const [query, setQuery] = useState("");
  const [show, setShow] = useState<Show>("all");
  const [picked, setPicked] = useState<ReadonlySet<number>>(() => new Set());
  // The current row of the list, and whether it comes from a step of the search.
  const [cursor, setCursor] = useState<{ row: number | null; jump: boolean }>({ row: null, jump: false });
  const current = cursor.row;
  const [anchor, setAnchor] = useState<number | null>(null);

  useEffect(() => {
    setQuery("");
    setPicked(new Set());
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

  const body = configBody(error, busy, lines.length, shown.length);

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
        {props.onUseReplace && whole ? (
          <button type="button" onClick={() => use(() => props.onUseReplace!(activeFile.section, activeFile.hash, sectionText(lines)))}>
            Use full section
          </button>
        ) : null}
      </>
    ) : undefined;

  return (
    <Dialog title="Config" label={`Config of ${device}`} head={<span class="t-value muted">{device}</span>} foot={foot} onClose={props.onClose}>
      <div class="whatif-config-bar">
        {props.toggle ? <button type="button" onClick={props.toggle}>
          {props.reveal ? "Hide sensitive lines" : "Verify to unmask"}
        </button> : null}
        {files && files.length > 1 ? (
          <select
            aria-label="Config source file"
            class="t-value"
            value={selectedFile}
            disabled={busy}
            onChange={(e) => {
              setPicked(new Set());
              select(e.currentTarget.value);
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
        <input {...NO_FILL}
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
        <button
          type="button"
          disabled={busy}
          onClick={() => {
            setPicked(new Set());
            reload();
          }}
        >
          Reload
        </button>
      </div>

      {body === "problem" ? (
        <Empty problem>{error}</Empty>
      ) : body === "loading" ? (
        <Empty>loading config lines</Empty>
      ) : body === "no-text" ? (
        <Empty>no config text</Empty>
      ) : body === "no-match" ? (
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
