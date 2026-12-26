// Masked spans are the default. Explicit unmasking pins all pages to the
// exact authorized section list, including when the view started at store.
import { useContext, useEffect, useRef, useState } from "preact/hooks";
import { ApiProblem, CONFIG_PAGE, allRows, getConfigText, getSourceLines, listConfigSections } from "../api/client";
import { hasScope, problemText } from "../auth/model";
import { UserContext } from "../auth/user";
import { type ConfigFileSpans, type ConfigLine, chunkSpanRanges, extractConfigFiles, sectionFiles } from "./sources";

/** Maximum `/sources` window requests per file load. */
export const MAX_WINDOWS = 16;

/** The scope of the read of the config sections and of the config text. */
export const CONFIG_SCOPE = "rsim.twin.config";

export interface ConfigRead {
  /** The text files of the device, or null before the first answer. */
  files: ConfigFileSpans[] | null;
  /** The file of `lines`, or "" with no file. */
  selectedFile: string;
  lines: ConfigLine[];
  /** True when `lines` holds each line of the file. */
  whole: boolean;
  /** True when the file has more windows than `MAX_WINDOWS`. */
  truncated: boolean;
  /** True while a read runs. */
  busy: boolean;
  /** The text of the problem of a failed read, or null. */
  error: string | null;
  /** Reads the files, and the lines of the first file. */
  reload: () => void;
  /** Reads the lines of a file of `files`. */
  select: (file: string) => void;
}

/**
 * The config text of `device` in `twin`. With `full`, the files are the
 * config sections of the device and the lines are each line of a section.
 * Else the lines are those inside the source spans of the functions of the
 * device. A change of an argument reads the files again.
 */
export function useConfigRead(twin: string, device: string, full = false): ConfigRead {
  const [files, setFiles] = useState<ConfigFileSpans[] | null>(null);
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [lines, setLines] = useState<ConfigLine[]>([]);
  const [whole, setWhole] = useState(false);
  const [truncated, setTruncated] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // The number of the newest read: the answer of an older read is dropped.
  const read = useRef(0);
  const pinned = useRef("");

  /** The lines of the windows of the spans of `f`, at most `MAX_WINDOWS` windows. */
  const spanLines = async (f: ConfigFileSpans): Promise<{ lines: ConfigLine[]; truncated: boolean }> => {
    const windows = chunkSpanRanges(f.ranges);
    const byNum = new Map<number, string>();
    for (const [first_line, last_line] of windows.slice(0, MAX_WINDOWS)) {
      try {
        const out = await getSourceLines(twin, { file: f.file, first_line, last_line });
        for (const line of out.lines) byNum.set(line.number, line.text);
      } catch (e: unknown) {
        if (e instanceof ApiProblem && e.code === "not_a_source_span") continue;
        throw e;
      }
    }
    return {
      lines: [...byNum.entries()].sort((a, b) => a[0] - b[0]).map(([number, text]) => ({ number, text })),
      truncated: windows.length > MAX_WINDOWS,
    };
  };

  /** Each line of the section `f`, page after page, while the read `id` is the newest read. A page of another file than the file of `f` is a failed read. */
  const sectionLines = async (f: ConfigFileSpans, id: number): Promise<ConfigLine[]> => {
    const out: ConfigLine[] = [];
    const total = f.ranges[0]?.[1] ?? 0;
    let first: number | null = 1;
    while (first !== null && id === read.current) {
      const page = await getConfigText(pinned.current, device.trim(), f.section, first);
      // A replacement edit must never use a prefix, a hole, or a duplicated
      // page as the complete file. Compare against the pinned section list.
      const end: number = Math.min(total, first + CONFIG_PAGE - 1);
      const next: number | null = end < total ? end + 1 : null;
      if (page.file !== f.file || page.total_lines !== total || page.lines.length !== end - first + 1 ||
          (page.next_line ?? null) !== next) {
        throw new Error(`${f.section} changed during the read`);
      }
      for (const line of page.lines) {
        if (line?.number !== out.length + 1 || typeof line.text !== "string") {
          throw new Error(`${f.section} changed during the read`);
        }
        out.push({ number: line.number, text: line.text });
      }
      first = next;
    }
    return out;
  };

  const loadFileLines = async (f: ConfigFileSpans, id: number) => {
    setBusy(true);
    setError(null);
    setLines([]);
    setWhole(false);
    setTruncated(false);
    try {
      const got = full ? { lines: await sectionLines(f, id), truncated: false } : await spanLines(f);
      if (id !== read.current) return;
      setLines(got.lines);
      setWhole(full);
      setTruncated(got.truncated);
    } catch (e: unknown) {
      if (id !== read.current) return;
      setLines([]);
      setWhole(false);
      setTruncated(false);
      setError(problemText(e));
    }
    setBusy(false);
  };

  /** The files of the device. A device with no source text has no file. */
  const readFiles = async (id:number): Promise<ConfigFileSpans[]> => {
    if (!full) {
      const table = await allRows(twin, "functions", { device: device.trim(), columns: "provenance" });
      return extractConfigFiles(table.columns, table.rows);
    }
    try {
      const list = await listConfigSections(twin, device.trim());
      if (id !== read.current) return [];
      pinned.current = list.snapshot;
      return sectionFiles(list.sections);
    } catch (e: unknown) {
      if (e instanceof ApiProblem && e.code === "no_source_text") return [];
      throw e;
    }
  };

  const discover = async () => {
    const id = ++read.current;
    setBusy(true);
    setError(null);
    setLines([]);
    setWhole(false);
    setTruncated(false);
    try {
      pinned.current = "";
      const found = await readFiles(id);
      if (id !== read.current) return;
      setFiles(found);
      const first = found[0];
      if (!first) {
        setSelectedFile("");
        setBusy(false);
        return;
      }
      setSelectedFile(first.file);
      await loadFileLines(first, id);
    } catch (e: unknown) {
      if (id !== read.current) return;
      setFiles([]);
      setSelectedFile("");
      setError(problemText(e));
      setBusy(false);
    }
  };

  useEffect(() => {
    setFiles(null);
    setSelectedFile("");
    void discover();
    return () => {
      read.current++;
    };
  }, [twin, device, full]);

  return {
    files,
    selectedFile,
    lines,
    whole,
    truncated,
    busy,
    error,
    reload: () => void discover(),
    select: (file) => {
      const next = files?.find((f) => f.file === file);
      if (!next) return;
      setSelectedFile(next.file);
      void loadFileLines(next, ++read.current);
    },
  };
}

export function useCanUnmask() {
  const user = useContext(UserContext);
  return !!user && hasScope(user, CONFIG_SCOPE) && hasScope(user,"rsim.twin.sources");
}

export function useDeviceConfig(twin: string, device: string, reveal = false): ConfigRead {
  const allowed = useCanUnmask();
  return useConfigRead(twin, device, allowed && reveal);
}
