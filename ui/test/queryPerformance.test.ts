/// <reference types="vite/client" />
import { afterEach, expect, it, vi } from "vitest";
import drawingJson from "../../crates/rsim-api/tests/golden/leaf-spine.path.json?raw";
import topologyJson from "../../crates/rsim-api/tests/golden/leaf-spine.topology.json?raw";
import pathJson from "../../crates/rsim-cli/tests/golden/leaf-spine.json?raw";
import { queryForMap, runQuery, type TraceResult } from "../src/api/client";
import type { PathAnswer } from "../src/api/types";
import type { TopologyOut } from "../src/topology/graph";
import { overlayOf, pathsOf } from "../src/topology/paths";
import { MAP_LAYERS, resolveScope, scopeApi } from "../src/topology/scope";

const path = JSON.parse(pathJson) as PathAnswer;
const drawing = JSON.parse(drawingJson) as TopologyOut;
const topology = JSON.parse(topologyJson) as TopologyOut;
const twin = "builtin.leaf-spine";
const qid = "qexample";
const target = `/v1/twins/${twin}/queries/${qid}`;
const out = { ...path, drawing };
const trace: TraceResult = { twin, qid, down: [], out, ms: 14, timing: { engineMs: 8, cacheHit: false } };

function followed(url: string, value: unknown) {
  const response = Response.json(value, { headers: { "server-timing": "engine;dur=8" } });
  Object.defineProperty(response, "url", { value: `https://example.test${url}` });
  return response;
}

afterEach(() => vi.unstubAllGlobals());

it("uses the redirected full answer and its timing, then opens the map without a replay", async () => {
  const send = vi.fn(async (_url: string, _init?: RequestInit) => followed(target + "?form=full&drawing=true", out));
  vi.stubGlobal("fetch", send);
  const made = await runQuery("store", { "destination.ip": "10.2.0.10" }, true);
  expect(made.twin).toBe(twin);
  expect(made.qid).toBe(qid);
  expect(made.timing).toEqual(trace.timing);
  const current = { ...made, ms: 14, down: [] };
  const map = await queryForMap(twin, qid, [], current);
  expect(map.trace).toBe(current);
  expect(overlayOf(map.drawing)).toEqual(overlayOf(drawing));
  expect(send.mock.calls.map(([url, init]) => [url, init?.method])).toEqual([["/v1/twins/store/queries?form=full&compact=true&drawing=true", "POST"]]);
});

it("does not request topology for query-only users and preserves link order", async () => {
  const send = vi.fn(async (_url: string) => followed(target + "?form=full", path));
  vi.stubGlobal("fetch", send);
  const result = await runQuery(twin, {}, false, ["b:2", "a:1"]);
  expect(result.out.drawing).toBeUndefined();
  expect(send.mock.calls).toHaveLength(1);
  expect(send.mock.calls[0]?.[0]).toBe(`/v1/twins/${twin}/queries?form=full&compact=true&down=b%3A2&down=a%3A1`);
});

it("loads a deep link once and rejects reuse across query ids, twins and ordered layers", async () => {
  const send = vi.fn(async (_url: string) => Response.json(out));
  vi.stubGlobal("fetch", send);
  await queryForMap(twin, qid, []);
  await queryForMap(twin, qid, [], { ...trace, qid: "other" });
  await queryForMap(twin, qid, [], { ...trace, twin: "other" });
  const cached = { ...trace, down: ["b", "a"] };
  expect((await queryForMap(twin, qid, ["b", "a"], cached)).trace).toBe(cached);
  expect(send).toHaveBeenCalledTimes(3);
  const fresh = await queryForMap(twin, qid, ["a", "b"], cached);
  expect(fresh.trace).not.toBe(cached);
  expect(fresh.trace.down).toEqual(["a", "b"]);
  const url = target + "?form=full&compact=true&drawing=true";
  expect(send.mock.calls.map(([u]) => u)).toEqual([url, url, url, url + "&down=a&down=b"]);
});

it("can read a summary redirect and a separate drawing", async () => {
  const send = vi.fn().mockResolvedValueOnce(followed(target, { kind: "path_brief" }))
    .mockResolvedValueOnce(Response.json(path)).mockResolvedValueOnce(Response.json(drawing));
  vi.stubGlobal("fetch", send);
  const made = await runQuery(twin, {}, true);
  const map = await queryForMap(twin, qid, [], { ...made, ms: 14, down: [] });
  expect(map.trace.out.drawing).toEqual(drawing);
  expect(send.mock.calls.map(([u]) => u)).toEqual([
    `/v1/twins/${twin}/queries?form=full&compact=true&drawing=true`, target + "?form=full&compact=true&drawing=true", target + "/topology",
  ]);
});

it("does not combine an answer and a drawing from different snapshots", async () => {
  const wrong = { ...drawing, twin: { ...drawing.twin, id: "another-twin" } };
  const send = vi.fn().mockResolvedValueOnce(Response.json(wrong));
  vi.stubGlobal("fetch", send);
  await expect(queryForMap(twin, qid, [], { ...trace, out: path })).rejects.toThrow("another snapshot");
  expect(send.mock.calls[0]?.[0]).toBe(target + "/topology");
});

it("falls back to separate centres when a proxy rejects the combined URL", async () => {
  const send = vi.fn().mockResolvedValueOnce(new Response("", { status: 414 }))
    .mockResolvedValueOnce(Response.json(topology)).mockResolvedValueOnce(Response.json(topology))
    .mockResolvedValueOnce(Response.json(topology));
  vi.stubGlobal("fetch", send);
  const view = await resolveScope({ kind: "device", device: "leaf1", expand: ["leaf2"] }, scopeApi(twin), null, null);
  expect(view.state).toBe("draw");
  expect(send).toHaveBeenCalledTimes(4);
  const params = send.mock.calls.map(([url]) => new URL(url, "https://example.test").searchParams);
  expect(params.map((p) => p.getAll("around"))).toEqual([["leaf1", "leaf2"], ["leaf1"], ["leaf2"], []]);
  expect(params[3]!.get("device")).toBe("leaf1,leaf2,leaf3,leaf4,spine1,spine2");
  if (view.state !== "draw") throw new Error("Missing topology");
  expect(view.devices.slice().sort()).toEqual(["leaf1", "leaf2", "leaf3", "leaf4", "spine1", "spine2"]);
  expect(view.topology.edges).toEqual(topology.edges);
});

it("requests a single induced graph for all path devices and expansions", async () => {
  const send = vi.fn(async (_url: string) => Response.json(topology));
  vi.stubGlobal("fetch", send);
  const view = await resolveScope({ kind: "paths", expand: ["leaf1", "leaf3"] }, scopeApi(twin), null, pathsOf(path));
  expect(view.state === "draw" && view.neighbours).toBe(true);
  expect(send).toHaveBeenCalledTimes(1);
  const params = new URL(send.mock.calls[0]![0], "https://example.test").searchParams;
  expect(params.getAll("around")).toEqual(["leaf1", "spine1", "leaf2", "spine2", "leaf3"]);
  expect(params.get("layer")).toBe(MAP_LAYERS);
  expect(params.get("hops")).toBe("1");
});

it("keeps the path-only fallback and the device limit when the union is too large", async () => {
  const refuse = () => Response.json({ code: "invalid_filter", detail: "the view has 2300 nodes, more than 2000" }, { status: 422 });
  const send = vi.fn().mockResolvedValueOnce(refuse()).mockResolvedValueOnce(Response.json(topology)).mockResolvedValueOnce(refuse());
  vi.stubGlobal("fetch", send);
  const api = scopeApi(twin);
  const paths = await resolveScope({ kind: "paths", expand: [] }, api, null, pathsOf(path));
  expect(paths.state === "draw" && paths.neighbours).toBe(false);
  expect(send.mock.calls[1]![0]).toContain("device=leaf1%2Cspine1%2Cleaf2%2Cspine2");
  expect(await resolveScope({ kind: "device", device: "leaf1", expand: [] }, api, null, null)).toEqual({ state: "too-many", count: 2300 });
  expect(send).toHaveBeenCalledTimes(3);
});
