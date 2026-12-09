// The read of the config text of a device: the collected text files from
// the provenance spans of the table `functions`, and the masked lines of one
// file from `/v1/twins/{twin}/sources`.
import { useEffect, useRef, useState } from "preact/hooks";
import { ApiProblem, allRows, getSourceLines } from "../api/client";
import { problemText } from "../auth/model";
import { type ConfigFileSpans, type ConfigLine, chunkSpanRanges, extractConfigFiles } from "./sources";

/** Maximum `/sources` window requests per file load. */
export const MAX_WINDOWS = 16;

export interface ConfigRead {
  /** The text files of the device, or null before the first answer. */
  files: ConfigFileSpans[] | null;
  /** The file of `lines`, or "" with no file. */
  selectedFile: string;
  lines: ConfigLine[];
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

/** The config text of `device` in `twin`. A change of either reads the files again. */
export function useConfigRead(twin: string, device: string): ConfigRead {
  const [files, setFiles] = useState<ConfigFileSpans[] | null>(null);
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [lines, setLines] = useState<ConfigLine[]>([]);
  const [truncated, setTruncated] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // The number of the newest read: the answer of an older read is dropped.
  const read = useRef(0);

  const loadFileLines = async (f: ConfigFileSpans, id: number) => {
    setBusy(true);
    setError(null);
    try {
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
      if (id !== read.current) return;
      setLines([...byNum.entries()].sort((a, b) => a[0] - b[0]).map(([number, text]) => ({ number, text })));
      setTruncated(windows.length > MAX_WINDOWS);
    } catch (e: unknown) {
      if (id !== read.current) return;
      setLines([]);
      setTruncated(false);
      setError(problemText(e));
    }
    setBusy(false);
  };

  const discover = async () => {
    const id = ++read.current;
    setBusy(true);
    setError(null);
    setLines([]);
    try {
      const table = await allRows(twin, "functions", { device: device.trim(), columns: "provenance" });
      if (id !== read.current) return;
      const found = extractConfigFiles(table.columns, table.rows);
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
  }, [twin, device]);

  return {
    files,
    selectedFile,
    lines,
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
