import { afterEach, expect, it, vi } from "vitest";
import { traceSites } from "../src/ladder/sites";

afterEach(() => vi.unstubAllGlobals());

function lookup(status: number) {
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(Response.json({ version: "3", devices: [{ name: "spine", site: "lab" }] }))
    .mockResolvedValueOnce(Response.json({ detail: "No alias table" }, { status })));
  return traceSites("snapshot-1", ["leaf", "spine"], new AbortController().signal);
}

it("keeps the matched sites when the secondary table is unavailable", async () => {
  expect([...await lookup(502)]).toEqual([["spine", "lab"]]);
});

it.each([403, 409, 410])("discards direct labels when a later read returns %i", async (status) => {
  await expect(lookup(status)).rejects.toMatchObject({ status });
});
