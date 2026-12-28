// The top bar: the wordmark, the snapshot control, the views, the
// preferences and the account menu.
import { useEffect, useState } from "preact/hooks";
import type { TwinRef } from "../api/client";
import type { Me, Twin } from "../api/types";
import { initials } from "../auth/model";
import { type ColourPref, type Prefs, ROW_HEIGHTS, type RowHeight, SIZE, THEMES, type ThemePref, scheme } from "../theme";
import { ageText, changeText, clockText, ofStore, reloadCause, runOptions, runTime, snapshotState, snapshotTime, utcText, type View } from "./frame";
import { HatchMark, HatchText } from "./Hatch";
import { Icon } from "./Icon";
import { MapColours } from "./MapColours";
import { MenuButton } from "./Menu";
import { Nav } from "./Nav";
import { Pill } from "./Pill";
import { Segmented } from "./Segmented";
import { reloadMark } from "./url";

declare const __RSIM_VERSION__: string;

/** The current time in ms, read again each second. */
function useNow(): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);
  return now;
}

const MODES = ["live", "pinned"] as const;
type Mode = (typeof MODES)[number];

/** The twins, the twin of the page and the pinned twin, which is null in Live mode. */
interface Shown {
  twins: TwinRef[];
  twin: string;
  pin: string | null;
  /** Pins the page to a twin, or with null sets Live mode. */
  onTwin: (id: string | null) => void;
}

/** The overlay of the snapshot control: the mode, the build, the reload error and the snapshots. */
function SnapshotMenu(props: Shown & { close: () => void }) {
  const now = useNow();
  const store = props.twins.find((t) => t.id === "store");
  const { options, chosen } = runOptions(props.twins, props.twin);
  const reload = reloadMark(props.twins);
  const loading = store?.loading ?? null;
  const loadingTime = snapshotTime(loading);
  const changes = changeText(store?.changed_devices, store?.removed_devices);
  return (
    <div class="snapshot-menu">
      {store?.held ? (
        <Segmented<Mode> label="Mode" value={props.pin === null ? "live" : "pinned"} options={MODES} onChange={(m) => props.onTwin(m === "live" ? null : props.twin)} />
      ) : null}
      {loading ? (
        <span class="snapshot-build" title={loadingTime !== null ? loading : undefined}>
          <span class="t-label">building</span>
          <span class="t-value">{loadingTime !== null ? utcText(loadingTime) : loading}</span>
        </span>
      ) : null}
      {reload ? (
        <div class="snapshot-error">
          <HatchMark>{reload.text}</HatchMark>
          <span class="t-value">{reload.title}</span>
        </div>
      ) : null}
      <div class="snapshot-options" role="menu" aria-label="Snapshots">
        {options.map((o) => (
          <button
            type="button"
            class="menu-item t-value run-option"
            role="menuitemradio"
            aria-checked={o.id === chosen}
            title={o.time !== null ? o.id : undefined}
            onClick={() => {
              props.close();
              if (o.id !== chosen) props.onTwin(o.id);
            }}
          >
            <span>{o.time !== null ? utcText(o.time) : o.id}</span>
            {o.state === "newest" ? <Pill tone="deliver">newest</Pill> : o.state === "older" ? <Pill tone="parameter">older</Pill> : null}
            {o.time !== null ? <span class="muted">{ageText(now - o.time)}</span> : null}
            {o.id === store?.held && store.changed_devices == null ? <HatchText>changed devices not known</HatchText> : null}
            {o.id === store?.held && changes ? <span class="muted">{changes}</span> : null}
          </button>
        ))}
      </div>
    </div>
  );
}

/**
 * The snapshot control: the time of the snapshot of the page and its state,
 * and the overlay `SnapshotMenu`. `state` is the label of a twin that cannot
 * answer, with its cause as the title, or null.
 */
function SnapshotControl(props: Shown & { info: Twin | null; state: { text: string; title: string } | null }) {
  const time = runTime(props.twin, props.info?.id === props.twin ? props.info.snapshot : null);
  const state = snapshotState(props.twins, props.pin);
  const error = state === "reload_error" ? props.twins.find((t) => t.id === "store")?.reload_error : null;
  const mark = error ? { text: reloadCause(error), title: undefined } : props.state;
  const name = ofStore(props.twins, props.twin) ? "Snapshot" : "Twin";
  return (
    <MenuButton
      kind="dialog"
      label={name}
      align="start"
      buttonClass="selector"
      button={
        <>
          <span class="t-label">{name}</span>
          {time !== null ? (
            <span class="t-value strong" title={props.twin}>
              {clockText(time)}
            </span>
          ) : props.twin !== "store" ? (
            <span class="t-value strong">{props.twin}</span>
          ) : null}
          {mark ? (
            <HatchMark title={mark.title}>{mark.text}</HatchMark>
          ) : state === "live" ? (
            <Pill tone="deliver">live</Pill>
          ) : state === "updating" || state === "pinned" || state === "older" ? (
            <Pill tone="parameter">{state}</Pill>
          ) : null}
          <Icon name="menu" size={SIZE.iconSmall} />
        </>
      }
    >
      {(close) => <SnapshotMenu twins={props.twins} twin={props.twin} pin={props.pin} onTwin={props.onTwin} close={close} />}
    </MenuButton>
  );
}

function Preferences(props: { prefs: Prefs; onPrefs: (p: Prefs) => void }) {
  const p = props.prefs;
  const [mapColours, setMapColours] = useState(false);
  return (
    <>
      <MenuButton kind="dialog" label="Preferences" buttonLabel="Preferences" buttonClass="icon" button={<Icon name="preferences" />}>
        {(close) => (
          <div class="prefs">
            <span class="t-label">Theme</span>
            <Segmented<ThemePref> label="Theme" value={p.theme} options={THEMES} onChange={(theme) => props.onPrefs({ ...p, theme })} />
            <span class="t-label">Colours</span>
            <Segmented<ColourPref>
              label="Colours"
              value={p.colours}
              options={["standard", "blue-orange"]}
              text={(c) => (c === "standard" ? "standard" : "blue and orange")}
              onChange={(colours) => props.onPrefs({ ...p, colours })}
            />
            <span class="t-label">Row height</span>
            <Segmented<RowHeight> label="Row height" value={p.row} options={ROW_HEIGHTS} onChange={(row) => props.onPrefs({ ...p, row })} />
            <span class="t-label">Topology</span>
            <span>
              <button
                type="button"
                onClick={() => {
                  close();
                  setMapColours(true);
                }}
              >
                Map colours
              </button>
            </span>
          </div>
        )}
      </MenuButton>
      {mapColours ? <MapColours prefs={p} scheme={scheme(p.theme)} onPrefs={props.onPrefs} onClose={() => setMapColours(false)} /> : null}
    </>
  );
}

function Account(props: { user: Me; canManageTokens: boolean; onTokens: () => void; onSignOut?: () => void }) {
  const u = props.user;
  const tierSummary = u.tiers.length ? u.tiers.join(", ") : "no tier";
  return (
    <MenuButton
      kind="menu"
      label="Account"
      buttonLabel={`Account of ${u.name}`}
      buttonClass="account"
      button={
        <>
          <span class="account-mark" aria-hidden="true">
            {initials(u.name)}
          </span>
          <Icon name="menu" size={SIZE.iconSmall} />
        </>
      }
    >
      {(close) => (
        <>
          <span class="account-name">
            <span class="strong">{u.name}</span>
            <span class="t-label">{tierSummary}</span>
          </span>
          {props.canManageTokens ? (
            <button
              type="button"
              class="menu-item"
              role="menuitem"
              tabIndex={-1}
              onClick={() => {
                close();
                props.onTokens();
              }}
            >
              My API tokens
            </button>
          ) : null}
          {props.onSignOut ? (
            <button type="button" class="menu-item" role="menuitem" tabIndex={-1} onClick={props.onSignOut}>
              Sign out
            </button>
          ) : null}
        </>
      )}
    </MenuButton>
  );
}

export function TopBar(props: {
  view: View | null;
  views?: readonly View[];
  /** The URL of a view. */
  href: (v: View) => string;
  onView: (v: View) => void;
  twins: TwinRef[];
  /** The twin of the requests of the page. */
  twin: string;
  /** The pinned twin, or null in Live mode. */
  pin: string | null;
  info: Twin | null;
  /** Pins the page to a twin, or with null sets Live mode. */
  onTwin: (id: string | null) => void;
  prefs: Prefs;
  onPrefs: (p: Prefs) => void;
  /** The signed-in user, or null on a server with no sign-in. */
  user: Me | null;
  canManageTokens?: boolean;
  onTokens: () => void;
  onSignOut?: () => void;
  /** The label of a twin that cannot answer, with its cause as the title, or null. */
  state: { text: string; title: string } | null;
  /** The number of enabled layers of the active what-if session, shown on the What-If tab. */
  whatIfCount?: number;
}) {
  const layers = props.info?.id === props.twin ? props.info.layers.length : 0;
  return (
    <header class="topbar">
      <span class="topbar-mark">
        <span class="t-wordmark">RSIM</span>
        <span class="t-label">{__RSIM_VERSION__}</span>
      </span>
      <SnapshotControl twins={props.twins} twin={props.twin} pin={props.pin} info={props.info} state={props.state} onTwin={props.onTwin} />
      <Nav view={props.view} views={props.views} href={props.href} onView={props.onView} whatIfCount={props.whatIfCount} />
      {layers && !props.whatIfCount ? <span class="muted">{layers} what-if layers</span> : null}
      <span class="topbar-end">
        <Preferences prefs={props.prefs} onPrefs={props.onPrefs} />
        {props.user ? (
          <>
            <span class="topbar-divider" aria-hidden="true" />
            <Account user={props.user} canManageTokens={props.canManageTokens ?? false} onTokens={props.onTokens} onSignOut={props.onSignOut} />
          </>
        ) : null}
      </span>
    </header>
  );
}
