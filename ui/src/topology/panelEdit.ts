// The What-If edit of the device panel: the open layer editor and the write
// of a layer.
import { useEffect, useRef, useState } from "preact/hooks";
import { problemText } from "../auth/model";
import type { EditFormKind, EditIn } from "../whatif/model";

/** The layer editor of the panel and the values that it starts with. */
export interface PanelEdit {
  /** The key of the editor. Each open takes the next number. */
  seq: number;
  kind: EditFormKind;
  iface: string;
  section?: string;
  baseHash?: string;
  text?: string;
}

export interface PanelEditState {
  /** The open editor, or null. */
  edit: PanelEdit | null;
  /** True while a write runs. */
  busy: boolean;
  open: (next: Omit<PanelEdit, "seq">) => void;
  close: () => void;
  /**
   * Writes a layer. After the write, the editor closes and the result is
   * null. After a refused write, the editor stays open and the result is
   * the detail of the problem.
   */
  run: (title: string | null, edits: EditIn[]) => Promise<string | null>;
}

/** The edit state of the panel of the card `id`; a change of `id` closes the editor. */
export function usePanelEdit(write: ((title: string | null, edits: EditIn[]) => Promise<void>) | undefined, id: string): PanelEditState {
  const [edit, setEdit] = useState<PanelEdit | null>(null);
  const [busy, setBusy] = useState(false);
  const revision = useRef(0);
  useEffect(() => {
    revision.current++;
    setBusy(false);
    setEdit(null);
  }, [id]);

  const run = async (title: string | null, edits: EditIn[]): Promise<string | null> => {
    if (!write) return null;
    const pending = ++revision.current;
    setBusy(true);
    try {
      await write(title, edits);
      if (pending === revision.current) setEdit(null);
      return null;
    } catch (e: unknown) {
      return pending === revision.current ? problemText(e) : null;
    } finally {
      if (pending === revision.current) setBusy(false);
    }
  };

  return {
    edit,
    busy,
    open: (next) => setEdit((prev) => ({ ...next, seq: (prev?.seq ?? 0) + 1 })),
    close: () => setEdit(null),
    run,
  };
}
