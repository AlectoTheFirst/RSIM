// Inline config source viewer and searcher for a device: discovers collected
// text files from `functions` provenance spans, loads masked lines through
// `/v1/twins/{twin}/sources`, and passes selected lines into config edits.
import { useEffect, useMemo, useState } from "preact/hooks";
import { ApiProblem, allRows, getSourceLines } from "../api/client";
import { Empty } from "../page/Card";
import {
  type ConfigFileSpans,
  type ConfigLine,
  chunkSpanRanges,
  extractConfigFiles,
  filterConfigLines,
  selectedLinesText,
} from "./sources";

export interface ConfigSourcesProps {
  twin: string;
  device: string;
  /** Loads lines immediately on mount when true. */
  autoLoad?: boolean;
  /** Called with section name and selected text for a `merge-snippet` edit. */
  onUseSnippet?: (section: string, text: string) => void;
  /** Called with section name and selected text for a `patch-stanza` edit. */
  onUsePatch?: (section: string, text: string) => void;
  /** Called with section name, blob hash and full loaded text for `replace-section`. */
  onUseReplace?: (section: string, hash: string | null, text: string) => void;
}

/** Maximum `/sources` window requests per file load to bound panel fetches. */
const MAX_WINDOWS = 16;

function errText(e: unknown): string {
  return e instanceof ApiProblem ? e.detail : e instanceof Error ? e.message : String(e);
}

export function ConfigSources(props: ConfigSourcesProps) {
  const { twin, device } = props;
  const [files, setFiles] = useState<ConfigFileSpans[] | null>(null);
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [lines, setLines] = useState<ConfigLine[]>([]);
  const [truncated, setTruncated] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<Set<number>>(() => new Set());

  const loadFileLines = async (f: ConfigFileSpans) => {
    setBusy(true);
    setError(null);
    setPicked(new Set());
    try {
      const windows = chunkSpanRanges(f.ranges);
      const take = windows.slice(0, MAX_WINDOWS);
      const byNum = new Map<number, string>();
      for (const [first_line, last_line] of take) {
        try {
          const out = await getSourceLines(twin, { file: f.file, first_line, last_line });
          for (const line of out.lines) byNum.set(line.number, line.text);
        } catch (e: unknown) {
          if (e instanceof ApiProblem && e.code === "not_a_source_span") continue;
          throw e;
        }
      }
      const merged = [...byNum.entries()]
        .sort((a, b) => a[0] - b[0])
        .map(([number, text]) => ({ number, text }));
      setLines(merged);
      setTruncated(windows.length > MAX_WINDOWS);
    } catch (e: unknown) {
      setLines([]);
      setTruncated(false);
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  };

  const discover = async () => {
    if (!twin || !device.trim()) return;
    setBusy(true);
    setError(null);
    setLines([]);
    setPicked(new Set());
    try {
      const table = await allRows(twin, "functions", { device: device.trim(), columns: "provenance" });
      const found = extractConfigFiles(table.columns, table.rows);
      setFiles(found);
      if (found.length === 0) {
        setSelectedFile("");
        setBusy(false);
        return;
      }
      const first = found[0]!;
      setSelectedFile(first.file);
      await loadFileLines(first);
    } catch (e: unknown) {
      setFiles([]);
      setSelectedFile("");
      setError(errText(e));
      setBusy(false);
    }
  };

  useEffect(() => {
    setFiles(null);
    setSelectedFile("");
    setLines([]);
    setError(null);
    setQuery("");
    setPicked(new Set());
    if (props.autoLoad && twin && device.trim()) {
      void discover();
    }
  }, [twin, device]);

  const activeFile = useMemo(() => files?.find((f) => f.file === selectedFile) ?? null, [files, selectedFile]);
  const visible = useMemo(() => filterConfigLines(lines, query), [lines, query]);

  const toggleLine = (num: number) => {
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(num)) next.delete(num);
      else next.add(num);
      return next;
    });
  };

  const pickVisible = () => {
    setPicked(new Set(visible.map((l) => l.number)));
  };

  const chosenText = useMemo(() => {
    if (picked.size > 0) return selectedLinesText(lines, picked);
    if (query.trim()) return visible.map((l) => l.text).join("\n");
    return "";
  }, [lines, picked, visible, query]);

  if (!twin || !device.trim()) return null;

  if (files === null && !busy) {
    return (
      <div class="whatif-config-bar">
        <button type="button" onClick={() => void discover()}>
          Load config lines
        </button>
      </div>
    );
  }

  return (
    <div class="whatif-config-box">
      <div class="whatif-config-bar">
        {files && files.length > 1 ? (
          <select
            aria-label="Config source file"
            class="t-value"
            value={selectedFile}
            disabled={busy}
            onChange={(e) => {
              const next = files.find((f) => f.file === e.currentTarget.value);
              if (next) {
                setSelectedFile(next.file);
                void loadFileLines(next);
              }
            }}
          >
            {files.map((f) => (
              <option key={f.file} value={f.file}>
                {f.section}
              </option>
            ))}
          </select>
        ) : activeFile ? (
          <span class="t-value muted">{activeFile.section}</span>
        ) : null}
        <input
          type="search"
          class="t-value whatif-config-search"
          value={query}
          placeholder="Search config"
          aria-label="Search config"
          onInput={(e) => setQuery(e.currentTarget.value)}
        />
        <button type="button" disabled={busy} onClick={() => void discover()}>
          Reload
        </button>
      </div>

      {error ? (
        <Empty problem>{error}</Empty>
      ) : busy ? (
        <Empty>loading config lines</Empty>
      ) : files && files.length === 0 ? (
        <Empty>no config text</Empty>
      ) : visible.length === 0 ? (
        <Empty>no matching lines</Empty>
      ) : (
        <div class="whatif-config-lines" role="listbox" aria-label="Config lines" aria-multiselectable="true">
          {visible.map((l) => {
            const on = picked.has(l.number);
            return (
              <button
                key={l.number}
                type="button"
                role="option"
                aria-selected={on}
                class={`whatif-config-line${on ? " selected" : ""}`}
                onClick={() => toggleLine(l.number)}
              >
                <span class="t-index muted whatif-config-num">{l.number}</span>
                <span class="t-value whatif-config-text">{l.text}</span>
              </button>
            );
          })}
        </div>
      )}

      {truncated ? <span class="t-label muted">showing first {MAX_WINDOWS * 200} lines</span> : null}

      {activeFile && lines.length > 0 ? (
        <div class="whatif-config-actions group">
          <button type="button" onClick={pickVisible} disabled={visible.length === 0}>
            Select shown
          </button>
          {picked.size > 0 ? (
            <button type="button" onClick={() => setPicked(new Set())}>
              Clear ({picked.size})
            </button>
          ) : null}
          {props.onUseSnippet ? (
            <button
              type="button"
              disabled={!chosenText}
              onClick={() => props.onUseSnippet!(activeFile.section, chosenText)}
            >
              Use in snippet
            </button>
          ) : null}
          {props.onUsePatch ? (
            <button
              type="button"
              disabled={!chosenText}
              onClick={() => props.onUsePatch!(activeFile.section, chosenText)}
            >
              Use in stanza patch
            </button>
          ) : null}
          {props.onUseReplace ? (
            <button
              type="button"
              onClick={() =>
                props.onUseReplace!(activeFile.section, activeFile.hash, lines.map((l) => l.text).join("\n"))
              }
            >
              Use full section
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
