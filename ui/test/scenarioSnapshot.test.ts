import { describe, expect, it, vi } from "vitest";
import { browser, json, unavailable } from "./installedBrowser";
import { getImpact, getTopology, onReplaced } from "../src/api/client";
import { activeTwinId, scenarioSelection, sessionForStore, sessionOf } from "../src/whatif/model";

const base = "snapshot-2026-12-01-120000";
const previous = "snapshot-2026-12-01-121000";
const held = "snapshot-2026-12-01-122000";
const id = base + "~d-1234567890abcdef~abc123";
const draft = sessionOf({
  rsim_json: 1, kind: "scenario", origin: "draft", scenario: "d-1234567890abcdef",
  base, base_state: "previous", revision: "r3",
  twin: { id, base, snapshot: null, layers: [] },
  layers: [{ layer: 1, title: "WAN", enabled: true, edits: ["link-down edge:eth2.7"], author: "operator", etag: "r3" }],
  revisions: [], previews: [],
});

describe("a draft outliving its base snapshot", () => {
  it("uses the selected pin without layers once the draft base is evicted", () => {
    const stale = sessionForStore(draft, { held, previous });
    expect(stale?.scenario.base_state).toBe("stale");
    expect(activeTwinId(previous, stale, "scenario")).toBe(previous);
    expect(activeTwinId(held, stale, "scenario")).toBe(held);
    expect(stale?.scenario.twin.id).toBe(id);
    expect(stale?.scenario.layers).toBe(draft.scenario.layers);
    expect(draft.scenario.base_state).toBe("previous");
  });

  it("keeps layers while the base is held, including during a new build", () => {
    const current = sessionForStore(draft, { held: base, previous: null });
    expect(current?.scenario.base_state).toBe("current");
    const older = sessionForStore(current, { held: previous, previous: base });
    expect(older?.scenario.base_state).toBe("previous");
    expect(activeTwinId(previous, older, "scenario")).toBe(id);
    expect(activeTwinId(previous, older, "base")).toBe(previous);
    expect(sessionForStore(older, { held: previous, previous: null })?.scenario.base_state).toBe("stale");
  });

  it("recovers immediately on a 410 and keeps an unrelated pin and the original draft", () => {
    const stale = sessionForStore(draft, { held, previous: base }, id);
    expect(scenarioSelection(stale, held, "scenario")).toEqual({ stale: true, basePin: held, mode: "base" });
    for (const pin of [id, base, null]) {
      expect(scenarioSelection(stale, pin, "scenario")).toEqual({ stale: true, basePin: null, mode: "base" });
    }
    const rebased = sessionOf({ ...draft.scenario, base: held, twin: { ...draft.scenario.twin, id: held + "~draft~new", base: held } });
    expect(scenarioSelection(sessionForStore(rebased, { held, previous }, id), held, "scenario").mode).toBe("scenario");
    expect(draft.scenario.base).toBe(base);
  });

  it("does not retry a scenario against a different snapshot after a 410", async () => {
    const api = browser();
    await api.authenticate(["getTopology", "getImpact"], ["rsim.twin.topology", "rsim.whatif.read", "rsim.twin.query"]);
    const expired = { code: "snapshot_replaced", detail: base + " is replaced by " + held };
    api.reply(json(expired, 410), json(expired, 410));
    const notify = vi.fn();
    onReplaced(notify);
    try {
      const problem = { status: 410, code: "unavailable", detail: unavailable };
      await expect(getTopology(id, {})).rejects.toMatchObject(problem);
      await expect(getImpact(id, { against: base })).rejects.toMatchObject(problem);
      const selection = { scenario: "d-1234567890abcdef", revision: "abc123" };
      expect(api.calls()).toEqual([
        { operation: "getTopology", snapshot: base, arguments: selection },
        { operation: "getImpact", snapshot: base, arguments: { ...selection, against: base } },
      ]);
      expect(notify.mock.calls).toEqual([[id], [id]]);
    } finally {
      onReplaced(null);
    }
  });
});
