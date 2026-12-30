// The pickers of the query card: the options under a field, with virtual
// rows, one page at a time.
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { allRows, rowPages } from "../api/client";
import {
  type TableRequest,
  PICKER_MAX,
  type EntryOption,
  type Suggestion,
  deviceOptions,
  endpointRows,
  ingressRequests,
  ingressStage,
  interfaceOptions,
  matchEndpoints,
  pickerQuery,
  placesByHost,
  recordsOf,
} from "./pick";
import { useVirtualRows } from "./VirtualRows";

/** The wait after the last key before the picker asks the API, in ms. */
const PICKER_WAIT_MS = 150;

/** The options of a picker and whether the API can give more. */
export interface Options<T> {
  list: T[];
  more: boolean;
  /** The number of pages that the list holds. */
  pages: number;
}

/** One cursor per source. A server page can be smaller than the picker page. */
export async function* pickerRows(twin: string, table: string, params: Record<string, string>, signal: AbortSignal) {
  let rows: unknown[][] = [];
  for await (const { page, restart } of rowPages(twin, table, params, signal)) {
    if (restart) rows = [];
    rows.push(...page.rows);
    if (rows.length >= PICKER_MAX || !page.next_cursor) {
      yield { ...page, rows };
      rows = [];
    }
  }
}

type Batch<T> = { list: T[]; more: boolean };

/** Read each unfinished prefix once and bind every continuation to the same snapshot. */
async function* batches(twin: string, requests: TableRequest[], signal: AbortSignal) {
  const sources = requests.map(({ table, params }) => pickerRows(twin, table, params, signal));
  let served = twin;
  let active = sources;
  while (active.length) {
    const pages = await Promise.all(active.map(async (source) => {
      const result = await source.next();
      if (result.done) throw new Error("Missing picker rows.");
      return result.value;
    }));
    signal.throwIfAborted();
    if (served === "store") served = pages[0]!.twin?.id ?? twin;
    if (pages.some((p) => p.twin?.id && p.twin.id !== served)) throw new Error("The lists belong to different snapshots.");
    active = active.filter((_, i) => pages[i]!.next_cursor);
    yield { served, records: pages.flatMap(recordsOf), more: active.length > 0 };
  }
}

/** Keep one reader until input, permission or twin changes, including while a page is in flight. */
export function usePicker<T>(key: string, pages: number, active: boolean, read: (signal: AbortSignal) => AsyncGenerator<Batch<T>>): Options<T> {
  const empty = { key, list: [], more: false, pages: 0 };
  const [out, setOut] = useState<Options<T> & { key: string }>(empty);
  const next = useRef<() => void>(() => {});
  useEffect(() => {
    setOut(empty);
    if (!active) return;
    const controller = new AbortController();
    const reader = read(controller.signal);
    let reading = false;
    let held = 0;
    const advance = async () => {
      if (reading || controller.signal.aborted) return;
      reading = true;
      try {
        const batch = await reader.next();
        if (controller.signal.aborted || batch.done) return;
        setOut({ key, ...batch.value, pages: ++held });
        reading = !batch.value.more;
      } catch {
        if (!controller.signal.aborted) setOut(empty);
      }
    };
    next.current = advance;
    const timer = setTimeout(advance, PICKER_WAIT_MS);
    return () => {
      controller.abort();
      clearTimeout(timer);
      void reader.return(undefined);
    };
  }, [key, active]);
  useEffect(() => {
    if (active && out.key === key && out.more && pages > out.pages) next.current();
  }, [key, pages, active, out]);
  return active && key === out.key ? out : empty;
}

export function useEndpoints(twin: string, value: string, active: boolean, pages = 1): Options<Suggestion> {
  const q = pickerQuery(value);
  return usePicker<Suggestion>(JSON.stringify([twin, value, active]), pages, !!(active && twin && q), async function* (signal) {
    if (!q) return;
    const requests = ["endpoint.prefix", "addresses.prefix"].map((filter) => ({
      table: "endpoints", params: { [filter]: q, limit: String(PICKER_MAX) },
    }));
    const found = new Map<string, Suggestion>();
    for await (const { served, records, more } of batches(twin, requests, signal)) {
      const fresh = matchEndpoints(endpointRows(records), q, Infinity).filter((s) => !found.has(s.name));
      if (!fresh.length && more) continue;
      if (fresh.length) {
        try {
          const att = await allRows(served, "attachments", {
            host: fresh.map((s) => s.name).join(","),
            columns: "host,device,interface",
            sort: "host,device,interface",
          }, signal);
          const places = placesByHost(recordsOf(att));
          for (const s of fresh) s.places = places.get(s.name) ?? [];
        } catch {
          signal.throwIfAborted();
        }
      }
      for (const s of fresh) found.set(s.name, s);
      yield { list: [...found.values()].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0), more };
    }
  });
}

/**
 * Calls `onAsk` each time `count` changes. The count at the mount is not a
 * new request, so a view that mounts again with the same count calls nothing.
 */
export function useAsk(count: number, onAsk: () => void): void {
  const asked = useRef(count);
  useEffect(() => {
    if (count === asked.current) return;
    asked.current = count;
    onAsk();
  }, [count]);
}

/**
 * The entry point list of the ingress field while `active`, `pages` pages
 * of it: the devices, or the entry interfaces of the device of the text,
 * with `found` first in the device list. The rows of another twin or
 * another stage do not show.
 */
export function useEntryList(twin: string, value: string, active: boolean, found: string | null, pages = 1): Options<EntryOption> {
  const stage = ingressStage(value);
  const rows = usePicker<Record<string, unknown>>(JSON.stringify([twin, value, active]), pages, active && !!twin, async function* (signal) {
    const list: Record<string, unknown>[] = [];
    for await (const { records, more } of batches(twin, ingressRequests(stage), signal)) {
      list.push(...records);
      yield { list: [...list], more };
    }
  });
  const list = stage.stage === "device" ? deviceOptions(rows.list, found, value, Infinity) : interfaceOptions(rows.list, value, Infinity);
  return { ...rows, list };
}

/**
 * The list of a picker under its field, with virtual rows. The focus stays
 * in the field, which names the active option; a press on an option
 * chooses it. When the list shows its last row and the API has more,
 * `onMore` asks for the next page.
 */
export function OptionList(props: {
  id: string;
  label: string;
  count: number;
  active: number;
  /** The height in px of a row that is not measured yet. */
  estimate: number;
  /** The class of the columns of a row. */
  columns: "one" | "two" | "three";
  option: (i: number) => ComponentChildren;
  onChoose: (i: number) => void;
  onMore?: () => void;
}) {
  const v = useVirtualRows({ count: props.count, estimate: props.estimate });
  const { first, end, padTop, padBottom } = v.window;
  useEffect(() => {
    if (props.active >= 0) v.scrollTo(props.active);
  }, [props.active]);
  useEffect(() => {
    if (props.onMore && props.count > 0 && end >= props.count) props.onMore();
  }, [end, props.count, props.onMore]);
  const rows = [];
  for (let i = first; i < end; i++) {
    rows.push(
      <div
        key={i}
        ref={v.measure(i)}
        id={`${props.id}-${i}`}
        class={`pick-option ${props.columns}`}
        role="option"
        aria-selected={i === props.active}
        aria-posinset={i + 1}
        aria-setsize={props.count}
        // A press keeps the focus in the field and the list open.
        onMouseDown={(e) => {
          e.preventDefault();
          props.onChoose(i);
        }}
      >
        {props.option(i)}
      </div>,
    );
  }
  return (
    <div class="pick" id={props.id} role="listbox" aria-label={props.label} ref={v.boxRef} onScroll={v.onScroll}>
      <div style={{ height: `${padTop}px` }} />
      {rows}
      <div style={{ height: `${padBottom}px` }} />
    </div>
  );
}
