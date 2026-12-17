import { expect, it } from "vitest";
import { impactKey, sessionForStore, sessionOf } from "../src/whatif/model";

it("keeps the same report through two refreshes and isolates rebases, edits and suites", () => {
  const base = "snapshot-2026-01-01-120000";
  const next = "snapshot-2026-01-01-120100";
  const session = sessionOf({
    rsim_json: 1, kind: "scenario", scenario: "outage", revision: "r1", base, base_state: "current",
    twin: { id: base + "~outage~abc", base, snapshot: null, layers: [] },
    layers: [{ layer: 1, title: "test", enabled: true, edits: ["link-down edge:eth1"], author: "test", etag: "r1" }],
    revisions: [],
  });
  const previous = sessionForStore(session, { held: next, previous: base });
  const stale = sessionForStore(previous, { held: "snapshot-2026-01-01-120200", previous: next });
  const key = impactKey(session, []);
  expect(key).toBeTruthy();
  expect(impactKey(previous, [])).toBe(key);
  expect(impactKey(stale, [])).toBe(key);
  expect(impactKey(stale, ["checks"])).not.toBe(key);
  expect(impactKey(null, [])).toBeNull();
  for (const edit of [{ base: next }, { revision: "r2" }, { scenario: "clone" }, { layers: [] }]) {
    expect(impactKey(sessionOf({ ...session.scenario, ...edit }), [])).not.toBe(key);
  }
});
