// The navigation of the top bar: the views of the page.
import { NAV, type View } from "./frame";

function Item(props: { view: View; current: View | null; href: string; onView: (v: View) => void; badge?: number }) {
  return (
    <a
      class="nav-item"
      href={props.href}
      aria-current={props.view === props.current ? "page" : undefined}
      onClick={(e) => {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
        e.preventDefault();
        props.onView(props.view);
      }}
    >
      <span>{props.view}</span>
      {props.badge ? <span class="nav-badge t-index">{props.badge}</span> : null}
    </a>
  );
}

/** The views as links. `href` gives the URL of a view. */
export function Nav(props: { view: View | null; views?: readonly View[]; href: (v: View) => string; onView: (v: View) => void; whatIfCount?: number }) {
  const views = props.views ?? NAV;
  return (
    <nav class="nav" aria-label="Views">
      {views.map((v) => (
        <Item view={v} current={props.view} href={props.href(v)} onView={props.onView} badge={v === "What-If" ? props.whatIfCount : undefined} />
      ))}
    </nav>
  );
}
