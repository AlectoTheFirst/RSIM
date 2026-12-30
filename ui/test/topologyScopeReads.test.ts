import { afterEach, expect, it, vi } from "vitest";
import { guestsOfNode } from "../src/topology/TopologyView";
import { enrichment, mapSites, routingLayers, scopeApi } from "../src/topology/scope";
import type { TopologyOut } from "../src/topology/graph";

const twin = "snapshot-2026-12-30-010000";
const signal = new AbortController().signal;
afterEach(() => vi.unstubAllGlobals());

it("skips inventory on a small map and keeps only site names and selected assignments when requested", async () => {
  const devices = Array.from({ length: 10_000 }, (_, i) => ({
    name: "device-" + i, site: i < 2 ? "lab" : "branch", address: "192.0.2.1",
  }));
  const inventory = { devices, sites: [{ name: "branch", display_name: "Branch", source: "manual" }] };
  const fetch = vi.fn(async () => Response.json(inventory));
  vi.stubGlobal("fetch", fetch);
  expect(await mapSites(null, false, true, signal)).toBeNull();
  expect(await mapSites("lab", true, false, signal)).toBeNull();
  expect(fetch).not.toHaveBeenCalled();
  const picker = await mapSites(null, true, true, signal);
  expect(picker?.devices).toEqual([]);
  expect(picker?.names).toEqual(["branch", "lab"]);
  expect(picker?.records.get("branch")?.display_name).toBe("Branch");
  const selected = await mapSites("lab", false, true, signal);
  expect(selected?.devices).toEqual([{ name: "device-0", site: "lab" }, { name: "device-1", site: "lab" }]);
  expect(JSON.stringify({ ...selected, records: [...selected!.records] }).length).toBeLessThan(300);
  expect(JSON.stringify(inventory).length).toBeGreaterThan(500_000);
});

it("limits table and routing enrichment to visible devices and keeps boundary links", async () => {
  const fetch = vi.fn(async (path: string) => {
    const url = new URL(path, "https://example.test");
    expect(url.searchParams.get("device")).toBe("edge,host");
    if (path.includes("/neighbours/rows")) {
      expect(url.searchParams.get("columns")).toBe("device,port,neighbour,remote_port");
      const next = url.searchParams.has("cursor");
      return Response.json({
        twin: { id: twin }, columns: ["device", "port", "neighbour", "remote_port"],
        rows: [[next ? "host" : "edge", "eth0", "outside", next ? "port1" : "port2"]],
        next_cursor: next ? null : "more",
      });
    }
    if (path.includes("/topology")) {
      expect(url.searchParams.get("layer")).toBe("overlay,underlay");
      return Response.json({ twin: { id: twin }, nodes: [], edges: [], layers: ["overlay", "underlay"] });
    }
    expect(path).toContain("/attachments/unique");
    expect(url.searchParams.get("columns")).toBe("device");
    return Response.json({ twin: { id: twin }, columns: ["device", "count"], rows: [["host", 10_000]] });
  });
  vi.stubGlobal("fetch", fetch);
  const api = scopeApi(twin, signal);
  const topology = { twin: { id: twin }, nodes: [], edges: [], layers: ["physical"] } as unknown as TopologyOut;
  expect(await api.endpointCounts([])).toEqual(new Map());
  expect(await api.outside([])).toEqual([]);
  expect(await routingLayers(topology, [], signal)).toBe(topology);
  expect(fetch).not.toHaveBeenCalled();
  const devices = ["edge", "host"];
  expect(await api.endpointCounts(devices)).toEqual(new Map([["host", 10_000]]));
  expect(await api.outside(devices)).toEqual([
    { device: "edge", port: "eth0", neighbour: "outside", remotePort: "port2" },
    { device: "host", port: "eth0", neighbour: "outside", remotePort: "port1" },
  ]);
  expect((await routingLayers(topology, devices, signal)).layers).toEqual(["physical", "overlay", "underlay"]);
  expect(fetch).toHaveBeenCalledTimes(4);
});

it("projects every guest page and distinguishes denied, incomplete and expired results", async () => {
  const fetch = vi.fn(async (path: string) => {
    const query = new URL(path, "https://example.test").searchParams;
    expect(query.get("device")).toBe("host");
    expect(query.get("columns")).toBe("device,endpoint,port");
    expect(query.get("limit")).toBe("1000");
    const page = Number(query.get("cursor"));
    return Response.json({
      twin: { id: twin }, columns: ["device", "endpoint", "port"],
      rows: Array.from({ length: 1000 }, (_, i) => ["host", "guest-" + (page * 1000 + i), "eth0"]),
      next_cursor: page === 9 ? null : String(page + 1),
    });
  });
  vi.stubGlobal("fetch", fetch);
  const read = () => guestsOfNode(twin, "host", signal);
  expect((await enrichment("Guests", false, read, [])).gap).toBe("Guests access denied");
  expect(fetch).not.toHaveBeenCalled();
  const guests = await read();
  expect(guests).toHaveLength(10_000);
  expect(guests.at(-1)?.label).toBe("guest-9999");
  expect(fetch).toHaveBeenCalledTimes(10);
  fetch.mockResolvedValueOnce(Response.json({ twin: { id: twin }, columns: [], rows: [], next_cursor: "more" }))
    .mockResolvedValueOnce(Response.json({ detail: "Read failed" }, { status: 502 }));
  expect(await enrichment("Guests", true, read, [])).toEqual({ value: [], gap: "Guests unavailable. Read failed" });
  fetch.mockResolvedValueOnce(Response.json({ twin: { id: "other" }, columns: [], rows: [] }));
  await expect(enrichment("Endpoints", true, () => scopeApi(twin).endpointCounts(["host"]), new Map())).rejects.toMatchObject({ status: 410 });
});
