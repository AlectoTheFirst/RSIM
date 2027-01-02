// The facts of the device of the device panel: its row of the table
// `devices`, or the problem of a failed read.
import { useEffect, useState } from "preact/hooks";
import { tableRows } from "../api/client";
import { problemText } from "../auth/model";
import { type FactValue, deviceFacts, deviceFactsParams } from "./select";

export interface PanelFacts {
  /** The facts of the row, or null before the answer, with no row and after a failed read. */
  list: FactValue[] | null;
  /** The text of the problem of a failed read, or null. */
  problem: string | null;
}

/** The facts of `device` in `twin`. The answer of the read of another device is not given. */
export function useDeviceFacts(twin: string, device: string): PanelFacts {
  const [facts, setFacts] = useState<({ twin: string; device: string } & PanelFacts) | null>(null);
  useEffect(() => {
    let live = true;
    tableRows(twin, "devices", deviceFactsParams(device))
      .then((t) => {
        if (live) setFacts({ twin, device, list: deviceFacts(t.columns, t.rows), problem: null });
      })
      .catch((e: unknown) => {
        if (live) setFacts({ twin, device, list: null, problem: problemText(e) });
      });
    return () => {
      live = false;
    };
  }, [twin, device]);
  return facts && facts.twin === twin && facts.device === device ? { list: facts.list, problem: facts.problem } : { list: null, problem: null };
}
