import { useEffect, useState } from "preact/hooks";
import { listSuites } from "../api/client";
import { problemText } from "../auth/model";
import type { SuiteBrief } from "./model";

export type SuiteSelection = "all" | string[];

export function useSuiteCatalog(selection: SuiteSelection) {
  const [catalog, setCatalog] = useState<SuiteBrief[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    listSuites(controller.signal)
      .then(({ suites }) => {
        if (!controller.signal.aborted) setCatalog(suites);
      })
      .catch((e) => {
        if (!controller.signal.aborted) setProblem(problemText(e));
      });
    return () => controller.abort();
  }, [attempt]);

  const retry = () => {
    setCatalog(null);
    setProblem(null);
    setAttempt((n) => n + 1);
  };
  const names = selection === "all" ? [] : selection;
  const missing = catalog ? names.filter((name) => !catalog.some((s) => s.suite === name)) : [];
  const ready = catalog !== null && missing.length === 0 && (selection === "all" || names.length > 0);
  return { catalog, problem, retry, names, missing, ready, request: selection === "all" ? undefined : selection };
}
