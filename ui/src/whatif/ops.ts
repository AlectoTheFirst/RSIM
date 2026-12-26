// The writes and reads of the active session on the routes of its kind:
// `/v1/drafts` for a draft, `/v1/scenarios` for a named scenario.
import {
  addDraftLayer,
  addScenarioLayer,
  changeDraftLayer,
  changeScenarioLayer,
  createDraft,
  deleteDraftLayer,
  deleteScenarioLayer,
  exportDraft,
  exportScenario,
  getDraft,
  getScenario,
  patchScenario,
  rebaseDraft,
  revertDraft,
  revertScenario,
} from "../api/client";
import type { components } from "../api/schema";
import { toast } from "../page/notes";
import { type ScenarioOut, type ScenarioSpec, type WhatIfSession, sessionEditable, sessionOf } from "./model";

type LayerIn = components["schemas"]["LayerIn"];
type LayerChange = components["schemas"]["LayerChange"];
type ScenarioPatchIn = components["schemas"]["ScenarioPatchIn"];

export interface SessionOps {
  get: () => Promise<ScenarioOut>;
  addLayer: (body: LayerIn) => Promise<ScenarioOut>;
  changeLayer: (layer: number, etag: string, body: LayerChange) => Promise<ScenarioOut>;
  deleteLayer: (layer: number, etag: string) => Promise<ScenarioOut>;
  patch: (body: ScenarioPatchIn) => Promise<ScenarioOut>;
  revert: (revision: string) => Promise<ScenarioOut>;
  exportSpec: () => Promise<ScenarioSpec>;
}

/** The calls of a session. */
export function sessionOps(session: WhatIfSession): SessionOps {
  const name = session.scenario.scenario;
  if (session.kind === "draft") {
    return {
      get: () => getDraft(name),
      addLayer: (b) => addDraftLayer(name, b),
      changeLayer: (n, etag, b) => changeDraftLayer(name, n, etag, b),
      deleteLayer: (n, etag) => deleteDraftLayer(name, n, etag),
      patch: (b) => rebaseDraft(name, b),
      revert: (revision) => revertDraft(name, { revision }),
      exportSpec: () => exportDraft(name),
    };
  }
  return {
    get: () => getScenario(name),
    addLayer: (b) => addScenarioLayer(name, b),
    changeLayer: (n, etag, b) => changeScenarioLayer(name, n, etag, b),
    deleteLayer: (n, etag) => deleteScenarioLayer(name, n, etag),
    patch: (b) => patchScenario(name, b),
    revert: (revision) => revertScenario(name, { revision }),
    exportSpec: () => exportScenario(name),
  };
}

/**
 * Adds `layer` to `session` when the user can change it, else to a new
 * draft: a copy of `session`, or a draft on `base` (the newest snapshot with
 * null) with no session. `created` is true for a new draft.
 */
export async function addLayerOrDraft(
  session: WhatIfSession | null,
  canWrite: boolean,
  base: string | null,
  layer: LayerIn,
): Promise<{ scenario: ScenarioOut; created: boolean }> {
  if (session && sessionEditable(session, canWrite)) {
    return { scenario: await sessionOps(session).addLayer(layer), created: false };
  }
  const scenario = await createDraft(session ? { clone_from: session.scenario.scenario, layer } : { base, layer });
  return { scenario, created: true };
}

/**
 * Adds `layer` as `addLayerOrDraft` does, gives the session of the answer
 * to `apply` and shows the note of the write. A refused write rejects with
 * its problem and shows no note.
 */
export async function addLayerNoted(
  session: WhatIfSession | null,
  canWrite: boolean,
  base: string | null,
  layer: LayerIn,
  apply: (next: WhatIfSession) => void,
): Promise<void> {
  const out = await addLayerOrDraft(session, canWrite, base, layer);
  apply(sessionOf(out.scenario));
  toast(out.created ? `draft ${out.scenario.scenario} created` : `layer ${out.scenario.layers.length} added to ${out.scenario.scenario}`);
}

import { review } from "../page/save";
import { current, exportReport, stamp } from "../api/session";
import { toastProblem } from "../page/notes";
export async function downloadJson(name:string,data:object) {
  const id = stamp();
  try {
    const result = await exportReport(data);
    current(id);
    review(result,name);
  } catch { if (stamp()===id) toastProblem("Export unavailable"); }
}
export async function exportSessionSpec(session: WhatIfSession): Promise<void> {
  const id = stamp();
  const spec = await sessionOps(session).exportSpec();
  current(id);
  review(spec, "Scenario specification");
}

import { keep, recall } from "../api/session";
/** The current session owns the only client-side draft reference. */
export const DRAFT_KEY = "rsim.whatif.draft";

export function storeDraft(name: string | null) { keep(DRAFT_KEY,name); }
export function storedDraft(): string | null { return recall<string>(DRAFT_KEY) ?? null; }
