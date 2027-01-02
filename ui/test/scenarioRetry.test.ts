// A named add can commit even when the answer never reaches the editor.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { addDraftLayer, addScenarioLayer } from "../src/api/client";
import { type ToastNote, dismiss, subscribe } from "../src/page/notes";
import { type ScenarioOut, sessionOf } from "../src/whatif/model";
import { addLayerNoted } from "../src/whatif/ops";

const layer = { title: 'Link "down"', enabled: true, edits: [{ kind: "state" as const, text: "link-down r1:eth0" }] };
const base = "snapshot-2026-12-04-070000";
const saved: ScenarioOut = {
  rsim_json: 2,
  kind: "scenario",
  scenario: "failover",
  base,
  revision: "r2",
  twin: { id: `${base}~failover~abc123`, base, snapshot: "2026-12-04T07:00:00Z", layers: [] },
  layers: [{ layer: 1, title: layer.title, enabled: true, author: "test", etag: "v1", edits: [] }],
  revisions: [],
};
const receipt = { rsim_json: 2, kind: "layer_receipt", scenario: saved.scenario, revision: saved.revision };
const path = "/v1/scenarios/failover/layers";
const request = vi.fn<typeof fetch>();
const key = (n: number) => new Headers(request.mock.calls[n]![1]?.headers).get("idempotency-key");

beforeEach(() => {
  vi.stubGlobal("fetch", request);
});

afterEach(() => {
  request.mockReset();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("a named layer add", () => {
  it("keeps the key on a busy retry and chooses a new key for another identical edit", async () => {
    vi.useFakeTimers();
    request
      .mockResolvedValueOnce(Response.json({ code: "too_many_queries" }, { status: 503 }))
      .mockResolvedValueOnce(Response.json(saved, { status: 201 }))
      .mockResolvedValueOnce(Response.json({ ...saved, revision: "r3" }, { status: 201 }));
    const first = addScenarioLayer("failover", layer);
    await vi.runAllTimersAsync();
    await expect(first).resolves.toEqual(saved);
    await expect(addScenarioLayer("failover", layer)).resolves.toMatchObject({ revision: "r3" });
    expect(request).toHaveBeenCalledTimes(3);
    expect(key(0)).toBeTruthy();
    expect(key(1)).toBe(key(0));
    expect(key(2)).toBeTruthy();
    expect(key(2)).not.toBe(key(0));
    expect(request.mock.calls).toMatchObject(Array(3).fill([path, { method: "POST", body: JSON.stringify(layer) }]));
  });

  it.each([
    ["connection loss", new TypeError("disconnected")],
    ["truncated JSON", new Response("{", { status: 201 })],
    ["incomplete scenario", Response.json({ scenario: "failover" }, { status: 201 })],
    ["timeout", Response.json({ code: "time_limit" }, { status: 503 })],
    ["oversized response", Response.json({ code: "resource_limit" }, { status: 503 })],
  ])("looks up the original add after %s", async (_, failure) => {
    if (failure instanceof Error) request.mockRejectedValueOnce(failure);
    else request.mockResolvedValueOnce(failure);
    request.mockResolvedValueOnce(Response.json(receipt, { status: 201 })).mockResolvedValueOnce(Response.json(saved));
    const input = { ...layer };
    const pending = addScenarioLayer("failover", input);
    input.title = "another edit";
    await expect(pending).resolves.toEqual(saved);
    expect(request).toHaveBeenCalledTimes(3);
    expect(key(0)).toBeTruthy();
    expect(key(1)).toBe(key(0));
    expect(request.mock.calls[0]).toMatchObject([path, { method: "POST", credentials: "same-origin", body: JSON.stringify(layer) }]);
    expect(request.mock.calls[1]).toMatchObject([path, { method: "POST", body: JSON.stringify({ receipt_for: layer }) }]);
    expect(request.mock.calls[2]![0]).toBe("/v1/scenarios/failover");
    expect(key(2)).toBeNull();
  });

  it.each([
    ["no receipt", Response.json({ code: "no_receipt" }, { status: 409 })],
    ["invalid body", Response.json({ code: "invalid_body" }, { status: 422 })],
    ["wrong scenario", Response.json({ ...receipt, scenario: "another" }, { status: 201 })],
    ["empty revision", Response.json({ ...receipt, revision: "" }, { status: 201 })],
  ])("asks the user to check the layers after receipt lookup reports %s", async (_, lookup) => {
    request.mockRejectedValueOnce(new TypeError("disconnected")).mockResolvedValueOnce(lookup);
    await expect(addScenarioLayer("failover", layer)).rejects.toThrow("Reopen failover and check its layers before adding this one again");
    expect(request).toHaveBeenCalledTimes(2);
    expect(request.mock.calls[1]![1]?.body).toBe(JSON.stringify({ receipt_for: layer }));
  });

  it.each([
    ["is unavailable", Response.json({ code: "resource_limit" }, { status: 503 })],
    ["has advanced to r3", Response.json({ ...saved, revision: "r3" })],
  ])("closes the editor with the saved revision if the head %s", async (_, head) => {
    request
      .mockRejectedValueOnce(new TypeError("disconnected"))
      .mockResolvedValueOnce(Response.json(receipt, { status: 201 }))
      .mockResolvedValueOnce(head);
    const apply = vi.fn();
    const notes: ToastNote[] = [];
    const stop = subscribe((note) => { if (note) notes.push(note); });
    try {
      const session = sessionOf({ ...saved, revision: "r1", layers: [] });
      await expect(addLayerNoted(session, true, null, layer, apply)).resolves.toBeUndefined();
      expect(apply).not.toHaveBeenCalled();
      expect(notes.at(-1)?.text).toContain("Layer saved to failover at r2");
      expect(notes.at(-1)?.text).toContain("Do not add the layer again");
      expect(request).toHaveBeenCalledTimes(3);
    } finally {
      stop();
      for (const note of notes) dismiss(note.id);
    }
  });

  it("passes a refusal through without a receipt request", async () => {
    request.mockResolvedValueOnce(Response.json({ code: "layer_conflict", detail: "conflicting edit" }, { status: 409 }));
    await expect(addScenarioLayer("failover", layer)).rejects.toMatchObject({ code: "layer_conflict", detail: "conflicting edit" });
    expect(request).toHaveBeenCalledTimes(1);
  });

  it("leaves a busy refusal in place after all retries", async () => {
    vi.useFakeTimers();
    request.mockImplementation(async () => Response.json({ code: "too_many_queries" }, { status: 503 }));
    const refused = expect(addScenarioLayer("failover", layer)).rejects.toMatchObject({ code: "too_many_queries" });
    await vi.runAllTimersAsync();
    await refused;
    expect(request.mock.calls).toMatchObject(Array(4).fill([path, { method: "POST", body: JSON.stringify(layer) }]));
    expect(key(0)).toBeTruthy();
    expect([key(1), key(2), key(3)]).toEqual(Array(3).fill(key(0)));
  });

  it("leaves a private draft on its existing write path", async () => {
    const lost = new TypeError("disconnected");
    request.mockRejectedValueOnce(lost);
    await expect(addDraftLayer("draft-1", layer)).rejects.toBe(lost);
    expect(request).toHaveBeenCalledTimes(1);
    expect(key(0)).toBeNull();
  });
});
