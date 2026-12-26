import { expect, it } from "vitest";
import { operation } from "../src/api/request";

it("sends a new scenario name as the scenario selector and preserves the base", () => {
  for (const base of [null, "snapshot-2026-12-01-120000"]) {
    const body = JSON.stringify({ name: "uplink", base });
    expect(operation("/v1/scenarios", { method: "POST", body })).toEqual({
      operation: "createScenario", arguments: { scenario: "uplink", base },
    });
  }
});

it("keeps the source and destination names distinct when cloning a scenario", () => {
  const body = JSON.stringify({ name: "copy" });
  expect(operation("/v1/scenarios/uplink/clone", { method: "POST", body })).toEqual({
    operation: "cloneScenario", arguments: { scenario: "uplink", name: "copy" },
  });
});
