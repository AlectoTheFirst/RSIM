// The row panel of the Tables view: each value of the row in full, the
// source lines of its spans, and the actions of the row.
import { useEffect, useRef, useState } from "preact/hooks";
import type { Column, SourceText, Span } from "../api/types";
import { CodeList } from "../page/CodeList";
import { HatchText } from "../page/Hatch";
import { Icon } from "../page/Icon";
import { Panel } from "../page/Panel";
import { SIZE } from "../theme";
import { type CellText, NOT_KNOWN, SPAN_SEMANTIC, isReasonOf, isRowSpan, rowSpans } from "./model";

/** The value of a fact: the text, each item of a list, or the hatch with the reason. */
function FactValue(props: { name: string; c: CellText; v: unknown; onCopy?: (text: string, what: string) => void }) {
  const { c, v } = props;
  if (!c.known) {
    return (
      <span class="row-unknown">
        <HatchText title={c.why}>{NOT_KNOWN}</HatchText>
        {c.why ? <span class="t-value muted">{c.why}</span> : null}
      </span>
    );
  }
  if (Array.isArray(v)) {
    const values = v.map((x) => (typeof x === "string" ? x : JSON.stringify(x)));
    return values.length > 1 ? <CodeList label={props.name} values={values} /> : <span class="t-value">{values[0]}</span>;
  }
  if (props.onCopy && c.text) {
    return (
      <span class="row-fact-value">
        <span class="t-value">{c.text}</span>
        <button type="button" class="icon small row-copy" aria-label={`Copy ${props.name}`} onClick={() => props.onCopy!(c.text, props.name)}>
          <Icon name="copy" size={SIZE.iconSmall} />
        </button>
      </span>
    );
  }
  return <span class="t-value">{c.text}</span>;
}

/** The source spans of the row: the lines of the open span, and each other span as a button that opens it. */
export function SourceLines(props: { spans: { text: string; span: Span | null }[]; load?: (s: Span, signal?: AbortSignal) => Promise<SourceText> }) {
  const { spans, load } = props;
  const loadable = (s: Span | null): s is Span => load !== undefined && s !== null && !isRowSpan(s);
  const [open, setOpen] = useState<number | null>(() => {
    const i = spans.findIndex((e) => loadable(e.span));
    return i < 0 ? null : i;
  });
  const [text, setText] = useState<Record<number, SourceText | null>>({});
  const [unavailable, setUnavailable] = useState<Record<number, string>>({});
  const [loadingIdx, setLoadingIdx] = useState<number | null>(null);
  const asked = useRef(new Set<number>());
  useEffect(() => {
    setText({});
    setUnavailable({});
    setLoadingIdx(null);
    asked.current = new Set();
  }, [load]);
  useEffect(() => {
    if (!load || open === null || asked.current.has(open)) return;
    const s = spans[open]?.span;
    if (!loadable(s ?? null)) return;
    const controller = new AbortController();
    const { signal } = controller;
    setLoadingIdx(open);
    load(s!, signal).then(
      (t) => {
        if (signal.aborted) return;
        asked.current.add(open);
        setLoadingIdx((cur) => (cur === open ? null : cur));
        setText((m) => ({ ...m, [open]: t }));
      },
      (e: unknown) => {
        if (signal.aborted) return;
        setLoadingIdx((cur) => (cur === open ? null : cur));
        setUnavailable((m) => ({ ...m, [open]: e instanceof Error ? e.message : String(e) }));
      },
    );
    return () => controller.abort();
  }, [open, load]);
  if (!spans.length) return null;
  const shown = open === null ? null : text[open];
  const err = open === null ? null : unavailable[open];
  return (
    <div class="row-section">
      <h3 class="t-section">Source lines</h3>
      {spans.map((e, i) =>
        loadable(e.span) ? (
          <button type="button" class="plain span-button t-value" aria-pressed={i === open} onClick={() => setOpen(i)}>
            {e.text}
          </button>
        ) : (
          <span class="span-text t-value">{e.text}</span>
        ),
      )}
      {open !== null && !shown && loadingIdx === open ? <span class="muted">Loading source lines</span> : null}
      {open !== null && !shown && err ? <span class="c-drop" role="alert">Source unavailable. {err}</span> : null}
      {shown ? (
        <>
          <CodeList label={shown.file} values={shown.lines.map((l) => l.text)} lineNumbers={shown.lines.map((l) => l.number)} code />
          {shown.note ? <span class="muted">{shown.note}</span> : null}
        </>
      ) : null}
    </div>
  );
}

export function RowPanel(props: {
  title: string;
  columns: readonly string[];
  defs: readonly (Column | undefined)[];
  row: readonly unknown[];
  cell: (j: number) => CellText;
  onClose: () => void;
  onPrevious: (() => void) | null;
  onNext: (() => void) | null;
  /** The masked lines of a span, or omitted when source reading is not permitted. */
  load?: (s: Span, signal?: AbortSignal) => Promise<SourceText>;
  onCopy?: (text: string, what: string) => void;
  actions: preact.ComponentChildren;
  returnFocus?: { current: HTMLElement | null };
}) {
  const { columns, defs, row } = props;
  const spans = rowSpans(columns, defs, row);
  return (
    <Panel
      title={<span class="t-value strong">{props.title}</span>}
      label="Row"
      class="row-panel"
      onClose={props.onClose}
      returnFocus={props.returnFocus}
      buttons={
        <>
          <button type="button" class="icon" aria-label="Previous row" disabled={!props.onPrevious} onClick={() => props.onPrevious?.()}>
            <Icon name="previous" size={SIZE.iconSmall} />
          </button>
          <button type="button" class="icon" aria-label="Next row" disabled={!props.onNext} onClick={() => props.onNext?.()}>
            <Icon name="next" size={SIZE.iconSmall} />
          </button>
        </>
      }
      foot={props.actions}
    >
      <div class="facts row-facts">
        {columns.map((c, j) => {
          if (defs[j]?.semantic === SPAN_SEMANTIC || isReasonOf(columns, c)) return null;
          return (
            <>
              <span class="t-label">{c}</span>
              <FactValue name={c} c={props.cell(j)} v={row[j]} onCopy={props.onCopy} />
            </>
          );
        })}
      </div>
      <SourceLines key={spans.map((e) => e.text).join(" ")} spans={spans} load={props.load} />
    </Panel>
  );
}
