import { useEffect, useRef, useState } from "preact/hooks";
import { rowPages } from "../api/client";
import { problemText } from "../auth/model";

type Rows = { key: string; rows: unknown[][]; columns: string[]; busy: boolean; more: boolean; problem: string | null };
const empty: Rows = { key: "", rows: [], columns: [], busy: false, more: false, problem: null };

/** A single reader owns both the cursor and the rows it continues. */
export function useRowPages(twin: string, table: string, params: Record<string, string>) {
  const key = JSON.stringify([twin, table, params]);
  const [state, set] = useState(empty);
  const next = useRef<() => void>(() => {});
  useEffect(() => {
    if (!twin) return;
    const controller = new AbortController();
    const reader = rowPages(twin, table, params, controller.signal);
    let reading = false;
    const load = async () => {
      if (reading || controller.signal.aborted) return;
      reading = true;
      set((s) => ({ ...(s.key === key ? s : empty), key, busy: true }));
      try {
        const { done, value } = await reader.next();
        if (controller.signal.aborted || done) return;
        const { restart, page } = value;
        set((s) => ({
          key,
          rows: restart ? page.rows : s.rows.concat(page.rows),
          columns: page.columns,
          busy: false,
          more: !!page.next_cursor,
          problem: null,
        }));
        reading = !page.next_cursor;
      } catch (e) {
        if (!controller.signal.aborted) set({ ...empty, key, problem: problemText(e) });
      }
    };
    next.current = load;
    void load();
    return () => {
      controller.abort();
      void reader.return();
    };
  }, [key]);
  return { ...(state.key === key && twin ? state : empty), load: next.current };
}
