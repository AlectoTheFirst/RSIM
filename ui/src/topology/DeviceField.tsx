// The fields Device and Site of the map: a name with the options that match
// its text, 50 at a time.
import { problemText } from "../auth/model";
import { NO_FILL } from "../page/nofill";
import { useEffect, useState } from "preact/hooks";
import { OptionList, pickerRows, usePicker } from "../page/Picker";
import { PICKER_CLOSED, PICKER_MAX, type PickerState, pickerKey } from "../page/pick";
import { siteLabel } from "../inventory/model";
import { SIZE } from "../theme";
import { devicePickParams, devicePicks } from "./draw";
import { sitePages } from "./scope";

interface Options {
  key: string;
  /** `label` is the text of an option whose text is not its name. */
  list: { name: string; label?: string; detail: string }[];
  more: boolean;
}

/**
 * A field with its option list. Enter or a choice of an option calls
 * `onChoose` with the name; Enter with no active option calls it with the
 * text of the field.
 */
function PickField(props: {
  id: string;
  label: string;
  listLabel: string;
  placeholder: string;
  class: string;
  columns: "one" | "two";
  text: string;
  onText: (t: string) => void;
  opts: Options;
  textKey: string;
  onMore: () => void;
  onOpen: (open: boolean) => void;
  onChoose: (name: string) => void;
  autoFocus?: boolean;
}) {
  const [state, setState] = useState<PickerState>(PICKER_CLOSED);
  const list = props.opts.key === props.textKey ? props.opts.list : [];
  const shown = state.open && list.length > 0;

  useEffect(() => setState((s) => ({ ...s, active: -1 })), [props.textKey]);
  useEffect(() => props.onOpen(state.open), [state.open]);

  const choose = (name: string) => {
    props.onText(name);
    setState(PICKER_CLOSED);
    props.onChoose(name);
  };

  return (
    <label class={`map-field ${props.class}`}>
      <span class="t-label">{props.label}</span>
      <span class="map-device-box">
        <input {...NO_FILL}
          class="t-value"
          value={props.text}
          placeholder={props.placeholder}
          autoFocus={props.autoFocus}
          spellcheck={false}
          autoComplete="off"
          role="combobox"
          aria-expanded={shown}
          aria-controls={props.id}
          aria-activedescendant={shown && state.active >= 0 ? `${props.id}-${state.active}` : undefined}
          onFocus={() => setState({ open: true, active: -1 })}
          onBlur={() => setState(PICKER_CLOSED)}
          onInput={(e) => {
            props.onText((e.target as HTMLInputElement).value);
            setState({ open: true, active: -1 });
          }}
          onKeyDown={(e) => {
            const r = pickerKey(state, e.key, list.length);
            if (r.handled) {
              e.preventDefault();
              if (e.key === "Escape") e.stopPropagation();
              setState(r.state);
              if (r.action === "choose") choose(list[state.active]!.name);
            } else if (e.key === "Enter") {
              e.preventDefault();
              choose(props.text.trim());
            } else if (e.key === "ArrowDown") {
              setState({ open: true, active: -1 });
            }
          }}
        />
        {shown ? (
          <OptionList
            id={props.id}
            label={props.listLabel}
            count={list.length}
            active={state.active}
            estimate={SIZE.button}
            columns={props.columns}
            option={(i) =>
              props.columns === "two" ? (
                <>
                  <span class="t-value">{list[i]!.name}</span>
                  <span class="t-label">{list[i]!.detail}</span>
                </>
              ) : (
                <span class="t-value">{list[i]!.label ?? list[i]!.name}</span>
              )
            }
            onChoose={(i) => choose(list[i]!.name)}
            onMore={props.opts.more ? props.onMore : undefined}
          />
        ) : null}
      </span>
    </label>
  );
}

/** The field Device: the devices of the twin from the table `devices`. Enter on an empty field gives the empty text. */
export function DeviceField(props: { twin: string; device: string; onDevice: (name: string) => void; autoFocus?: boolean }) {
  const [text, setText] = useState(props.device);
  const [open, setOpen] = useState(false);
  const [pages, setPages] = useState(1);
  const key = `${props.twin}\u0000${text.trim()}`;

  useEffect(() => setText(props.device), [props.device]);
  useEffect(() => setPages(1), [key, open]);
  const opts = usePicker<Options["list"][number]>(key, pages, open && !!props.twin, async function* (signal) {
    const devices = new Map<string, Options["list"][number]>();
    const params = devicePickParams(text, PICKER_MAX);
    let served = props.twin;
    for await (const page of pickerRows(props.twin, "devices", params, signal)) {
      if (served !== "store" && page.twin?.id !== served) throw new Error("The devices belong to different snapshots.");
      served = page.twin.id;
      for (const d of devicePicks(page)) devices.set(d.name, { name: d.name, detail: d.vendor ?? "" });
      yield { list: [...devices.values()], more: !!page.next_cursor };
    }
  });

  return (
    <PickField
      id="map-device-list"
      label="Device"
      listLabel="Devices"
      placeholder="Jump to device"
      class="map-device"
      columns="two"
      text={text}
      onText={setText}
      opts={{ key, ...opts }}
      textKey={key}
      onMore={() => setPages((p) => (p === opts.pages ? p + 1 : p))}
      onOpen={setOpen}
      onChoose={props.onDevice}
      autoFocus={props.autoFocus}
    />
  );
}

/** A new query, twin or map scope starts a new site list. */
export function SiteField(props: { scope: string; onSite: (site: string) => void; onProblem: (text: string | null) => void }) {
  const [text, setText] = useState("");
  const [pages, setPages] = useState(1);
  const [open, setOpen] = useState(false);
  const key = JSON.stringify([props.scope, text.trim()]);
  useEffect(() => {
    setPages(1);
    props.onProblem(null);
  }, [key, open]);
  const opts = usePicker<Options["list"][number]>(key, pages, open, async function* (signal) {
    const list: Options["list"] = [];
    try {
      for await (const page of sitePages(text, signal)) {
        for (const name of page.names) {
          const site = page.records.get(name);
          list.push({ name, label: site ? siteLabel(site) : name, detail: "" });
        }
        yield { list: [...list], more: page.more };
      }
    } catch (e) {
      if (!signal.aborted) props.onProblem(problemText(e));
      throw e;
    }
  });

  return (
    <PickField
      id="map-site-list"
      label="Site"
      listLabel="Sites"
      placeholder="All sites"
      class="map-device"
      columns="one"
      text={text}
      onText={setText}
      opts={{ key, ...opts }}
      textKey={key}
      onMore={() => setPages((p) => (p === opts.pages ? p + 1 : p))}
      onOpen={setOpen}
      onChoose={props.onSite}
    />
  );
}
