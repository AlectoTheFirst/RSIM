import { describe, expect, it, vi } from "vitest";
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
    const notify = vi.fn();
    const fetch = vi.fn(async (_url: string) => new Response(JSON.stringify({
      code: "snapshot_replaced", detail: base + " is replaced by " + held,
    }), { status: 410, headers: { "content-type": "application/problem+json" } }));
    vi.stubGlobal("fetch", fetch);
    onReplaced(notify);
    try {
      await expect(getTopology(id, {})).rejects.toMatchObject({ status: 410 });
      await expect(getImpact(id, { against: base })).rejects.toMatchObject({ status: 410 });
      expect(fetch).toHaveBeenCalledTimes(2);
      expect(fetch.mock.calls.map(([url]) => url)).toEqual([
        "/v1/twins/" + id + "/topology", "/v1/twins/" + id + "/impact?against=" + base,
      ]);
      expect(notify.mock.calls).toEqual([[id], [id]]);
    } finally {
      onReplaced(null);
      vi.unstubAllGlobals();
    }
  });
});
