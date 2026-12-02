// The content of a page: the page head, the cards, and the layout of the
// content with the panel at its right.
import type { ComponentChildren } from "preact";
import { useRef, useState } from "preact/hooks";
import { SIZE } from "../theme";
import { PANEL_STEP, loadPanelWidth, panelWidthOf, savePanelWidth } from "./panelWidth";

/** The head of a page: the tabs or the controls of the page, and the actions at the right. */
export function PageHead(props: { tabs?: ComponentChildren; actions?: ComponentChildren }) {
  return (
    <div class="page-head">
      {props.tabs ?? null}
      {props.actions ? <span class="page-actions group">{props.actions}</span> : null}
    </div>
  );
}

/**
 * A card on the page ground. `title` is the section title of its head and
 * `head` the other content of the head, at the right of the title. `foot`
 * is a row of actions below the body. `flush` drops the padding of the
 * body, for a table or a drawing that runs to the border. `fill` makes the
 * card take the rest of the height of a `page fill`.
 */
export function Card(props: {
  title?: string;
  head?: ComponentChildren;
  foot?: ComponentChildren;
  /** The name of the card when it has no title. */
  label?: string;
  flush?: boolean;
  fill?: boolean;
  class?: string;
  children?: ComponentChildren;
}) {
  const cls = ["card", props.flush ? "flush" : "", props.fill ? "fill" : "", props.class ?? ""].filter(Boolean).join(" ");
  const headed = props.title !== undefined || props.head !== undefined;
  return (
    <section class={cls} aria-label={props.title === undefined ? props.label : undefined}>
      {headed ? (
        <div class="card-head">
          {props.title !== undefined ? <h2 class="t-section">{props.title}</h2> : null}
          {props.head ?? null}
        </div>
      ) : null}
      <div class="card-body">{props.children}</div>
      {props.foot ? <div class="card-foot group">{props.foot}</div> : null}
    </section>
  );
}

/** The state of a card or a list with no content: words in `ink-muted`, or a problem in `drop`. */
export function Empty(props: { problem?: boolean; role?: "row"; children?: ComponentChildren }) {
  return (
    <div class={`empty ${props.problem ? "c-drop" : "muted"}`} role={props.role}>
      {props.children}
    </div>
  );
}

/**
 * The content at the left and, when `panel` is given, the panel at its
 * right. The handle at the left edge of the panel sets the width of the
 * panel with the pointer or the arrow keys, and the width is kept in the
 * browser.
 */
export function PanelLayout(props: { panel?: ComponentChildren | null; children?: ComponentChildren; fill?: boolean }) {
  const open = props.panel !== undefined && props.panel !== null && props.panel !== false;
  const [width, setWidth] = useState(loadPanelWidth);
  const box = useRef<HTMLDivElement>(null);
  const room = () => box.current?.getBoundingClientRect().width ?? 0;
  const set = (w: number) => {
    const next = panelWidthOf(w, room());
    setWidth(next);
    savePanelWidth(next);
  };
  const onDown = (e: PointerEvent) => {
    const el = box.current;
    if (!el || e.button !== 0) return;
    e.preventDefault();
    const grip = e.currentTarget as HTMLElement;
    grip.setPointerCapture(e.pointerId);
    const right = el.getBoundingClientRect().right;
    const move = (m: PointerEvent) => setWidth(panelWidthOf(right - m.clientX - SIZE.cardGap / 2, room()));
    const up = (u: PointerEvent) => {
      grip.removeEventListener("pointermove", move);
      grip.removeEventListener("pointerup", up);
      grip.removeEventListener("pointercancel", up);
      set(right - u.clientX - SIZE.cardGap / 2);
    };
    grip.addEventListener("pointermove", move);
    grip.addEventListener("pointerup", up);
    grip.addEventListener("pointercancel", up);
  };
  const onKey = (e: KeyboardEvent) => {
    const d = e.key === "ArrowLeft" ? PANEL_STEP : e.key === "ArrowRight" ? -PANEL_STEP : 0;
    if (d === 0) return;
    e.preventDefault();
    set(width + d);
  };
  return (
    <div
      ref={box}
      class={`with-panel${open ? " open" : ""}${props.fill ? " fill" : ""}`}
      style={open ? { "--panel-w": `${width}px` } : undefined}
    >
      <div class="with-panel-main">{props.children}</div>
      {open ? (
        <div
          class="panel-grip"
          role="separator"
          aria-orientation="vertical"
          aria-label="Panel width"
          aria-valuenow={width}
          tabIndex={0}
          onPointerDown={onDown}
          onKeyDown={onKey}
          onDblClick={() => set(SIZE.panel)}
        />
      ) : null}
      {open ? props.panel : null}
    </div>
  );
}
